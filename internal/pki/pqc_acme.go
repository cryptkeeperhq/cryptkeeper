package pki

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/go-pg/pg/v10"
	"github.com/google/uuid"
)

// NIST FIPS 204 OID for ML-DSA-65 (2.16.840.1.101.3.4.3.18)
var oidMLDSA65Sig = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

// deriveMLDSA65CAKey deterministically derives a FIPS 204 ML-DSA-65 signing key pair
// for an Intermediate CA from the master barrier key + Sub-CA ID so every Active Sub-CA
// can issue PQC Hybrid (ECDSA-P256 + ML-DSA-65) certificates immediately.
func (s *Service) deriveMLDSA65CAKey(caID string) (*mldsa65.PublicKey, *mldsa65.PrivateKey) {
	bk, err := s.currentBarrierKey()
	if err != nil {
		return nil, nil
	}
	seed := sha256.Sum256(append([]byte("cryptkeeper:pki:mldsa65:"+caID+":"), bk...))
	return mldsa65.NewKeyFromSeed(&seed)
}

func pqcCertSigningPayload(serialHex, cn string, notAfter time.Time, pubKeyBytes []byte) []byte {
	h := sha256.New()
	h.Write([]byte("cryptkeeper:pqc-hybrid-x509:v1:"))
	h.Write([]byte(serialHex))
	h.Write([]byte("|"))
	h.Write([]byte(cn))
	h.Write([]byte("|"))
	h.Write([]byte(notAfter.UTC().Format(time.RFC3339)))
	h.Write([]byte("|"))
	h.Write(pubKeyBytes)
	return h.Sum(nil)
}

// buildMLDSA65Extension signs the leaf certificate's identity & public key using NIST FIPS 204 ML-DSA-65
// and returns an X.509 v3 extension carrying the raw 3309-byte ML-DSA-65 signature.
func (s *Service) buildMLDSA65Extension(caID, serialHex, cn string, notAfter time.Time, leafPubDER []byte) (pkix.Extension, error) {
	_, priv := s.deriveMLDSA65CAKey(caID)
	if priv == nil {
		return pkix.Extension{}, ErrSealed
	}
	payload := pqcCertSigningPayload(serialHex, cn, notAfter, leafPubDER)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(priv, payload, nil, false, sig); err != nil {
		return pkix.Extension{}, fmt.Errorf("pki: mldsa65 hybrid sign: %w", err)
	}
	return pkix.Extension{
		Id:       oidMLDSA65Sig,
		Critical: false, // Allows standard TLS stacks to parse X.509 while PQC verifiers check the FIPS 204 sig
		Value:    sig,
	}, nil
}

// VerifyPQCHybridCertificate verifies the embedded NIST FIPS 204 ML-DSA-65 signature
// inside a Hybrid X.509 certificate issued by CryptKeeper.
func (s *Service) VerifyPQCHybridCertificate(certID string) (bool, string, error) {
	rec, err := s.store.GetCertificate(certID)
	if err != nil {
		return false, "", err
	}
	x509Cert, err := parseCertPEM(rec.CertificatePEM)
	if err != nil {
		return false, "", err
	}
	var mldsaSig []byte
	for _, ext := range x509Cert.Extensions {
		if ext.Id.Equal(oidMLDSA65Sig) {
			mldsaSig = ext.Value
			break
		}
	}
	if len(mldsaSig) == 0 {
		return false, "Classical X.509 only (no ML-DSA-65 hybrid extension present)", nil
	}
	pubDER, err := x509.MarshalPKIXPublicKey(x509Cert.PublicKey)
	if err != nil {
		return false, "", err
	}
	pub, _ := s.deriveMLDSA65CAKey(rec.IntermediateID)
	payload := pqcCertSigningPayload(fmt.Sprintf("%x", x509Cert.SerialNumber), x509Cert.Subject.CommonName, x509Cert.NotAfter, pubDER)
	ok := mldsa65.Verify(pub, payload, nil, mldsaSig)
	if !ok {
		return false, "ML-DSA-65 hybrid signature verification FAILED", nil
	}
	return true, fmt.Sprintf("Valid NIST FIPS 204 ML-DSA-65 hybrid signature (%d bytes, OID 2.16.840.1.101.3.4.3.18)", len(mldsaSig)), nil
}

// ============================================================================
// Built-in RFC 8555 ACME v2 Auto-Enrollment Engine
// ============================================================================

type ACMEOrder struct {
	ID             string    `json:"id"`
	AccountID      string    `json:"account_id,omitempty"`
	Status         string    `json:"status"` // ready, valid
	Identifiers    []string  `json:"identifiers"`
	CertificatePEM string    `json:"certificate_pem,omitempty"`
	CertificateID  string    `json:"certificate_id,omitempty"`
	ExpiresAt      time.Time `json:"expires_at"`
	CreatedAt      time.Time `json:"created_at"`
}

type ACMEEngine struct {
	pki      *Service
	db       *pg.DB
	mu       sync.RWMutex
	nonces   map[string]time.Time
	orders   map[string]*ACMEOrder
	accounts map[string]*ACMEAccount
	eabKeys  map[string]*ACMEEABKey
}

func NewACMEEngine(pkiSvc *Service) *ACMEEngine {
	return &ACMEEngine{
		pki:      pkiSvc,
		nonces:   make(map[string]time.Time),
		orders:   make(map[string]*ACMEOrder),
		accounts: make(map[string]*ACMEAccount),
		eabKeys:  make(map[string]*ACMEEABKey),
	}
}

func (a *ACMEEngine) NewNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	n := hex.EncodeToString(b)
	exp := time.Now().UTC().Add(15 * time.Minute)
	a.mu.RLock()
	db := a.db
	a.mu.RUnlock()
	if db != nil {
		_, _ = db.Exec(`DELETE FROM acme_nonces WHERE expires_at <= NOW()`)
		_, _ = db.Exec(`INSERT INTO acme_nonces (nonce, expires_at) VALUES (?, ?)`, n, exp)
		return n
	}
	a.mu.Lock()
	if len(a.nonces) > 4096 {
		now := time.Now().UTC()
		for k, v := range a.nonces {
			if now.After(v) {
				delete(a.nonces, k)
			}
		}
	}
	a.nonces[n] = exp
	a.mu.Unlock()
	return n
}

func (a *ACMEEngine) CreateOrder(domains []string) (*ACMEOrder, error) {
	return a.CreateOrderForAccount("", domains)
}

func (a *ACMEEngine) CreateOrderForAccount(accountID string, domains []string) (*ACMEOrder, error) {
	if len(domains) == 0 {
		return nil, errors.New("acme: at least one DNS identifier is required")
	}
	order := &ACMEOrder{
		ID:          uuid.New().String(),
		AccountID:   accountID,
		Status:      "ready",
		Identifiers: domains,
		ExpiresAt:   time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:   time.Now().UTC(),
	}
	a.mu.Lock()
	a.orders[order.ID] = order
	a.mu.Unlock()
	a.persistOrder(order)
	return order, nil
}

func (a *ACMEEngine) FinalizeOrder(orderID, csrPEM, intermediateID string, pqcHybrid bool) (*ACMEOrder, *IssuedBundle, error) {
	return a.FinalizeOrderWithTTL(orderID, csrPEM, intermediateID, pqcHybrid, 90)
}

func (a *ACMEEngine) FinalizeOrderWithTTL(orderID, csrPEM, intermediateID string, pqcHybrid bool, ttlDays int) (*ACMEOrder, *IssuedBundle, error) {
	order, ok := a.GetOrder(orderID)
	if !ok {
		return nil, nil, errors.New("acme: order not found")
	}
	if order.Status != "ready" {
		return nil, nil, fmt.Errorf("acme: order is in state %q (expected ready)", order.Status)
	}
	if time.Now().UTC().After(order.ExpiresAt) {
		return nil, nil, errors.New("acme: order has expired")
	}
	if ttlDays <= 0 {
		ttlDays = 90
	}

	caID := intermediateID
	if caID == "" {
		cas, err := a.pki.ListIntermediates("")
		if err != nil {
			return nil, nil, err
		}
		for _, ca := range cas {
			if ca.Status == "active" {
				caID = ca.ID
				break
			}
		}
	}
	if caID == "" {
		return nil, nil, errors.New("acme: no active PKI Sub-CA available to fulfill order")
	}

	alg := "ECDSA-P256"
	if pqcHybrid {
		alg = "ECDSA-P256+ML-DSA-65"
	}
	bundle, err := a.pki.IssueCertificate(IssueCertificateRequest{
		IntermediateID: caID,
		Profile:        ProfileTLSServer,
		CommonName:     order.Identifiers[0],
		DNSNames:       order.Identifiers,
		TTLDays:        ttlDays,
		Algorithm:      alg,
		CSRPEM:         csrPEM,
		IssuedBy:       "acme-v2",
	})
	if err != nil {
		return nil, nil, err
	}

	a.mu.Lock()
	order.Status = "valid"
	order.CertificatePEM = bundle.Certificate.CertificatePEM + "\n" + bundle.CAChainPEM
	order.CertificateID = bundle.Certificate.ID
	a.orders[order.ID] = order
	a.mu.Unlock()
	a.persistOrder(order)
	return order, bundle, nil
}

func (a *ACMEEngine) ListOrders() []*ACMEOrder {
	if dbOrders, ok := a.listOrdersFromDB(); ok {
		return dbOrders
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]*ACMEOrder, 0, len(a.orders))
	for _, o := range a.orders {
		out = append(out, o)
	}
	return out
}

func (a *ACMEEngine) GetOrder(id string) (*ACMEOrder, bool) {
	if dbOrder, ok := a.loadOrderFromDB(id); ok {
		return dbOrder, true
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	o, ok := a.orders[id]
	return o, ok
}
