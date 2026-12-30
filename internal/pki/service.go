package pki

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
	"github.com/go-pg/pg/v10"
	"github.com/google/uuid"
)

// Certificate usage profiles
const (
	ProfileKMIPClient  = "kmip-client"
	ProfileMTLSAccess  = "mtls-access"
	ProfileTLSServer   = "tls-server"
	ProfileCodeSigning = "code-signing"
	ProfileCustom      = "custom"
)

type ProfileSpec struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	DefaultTTLD int      `json:"default_ttl_days"`
	ExtUsages   []string `json:"ext_usages"`
}

func SupportedProfiles() []ProfileSpec {
	return []ProfileSpec{
		{
			ID:          ProfileKMIPClient,
			Name:        "KMIP Client (mTLS)",
			Description: "Authenticates KMIP 1.4/2.1 clients (VMware vSAN, MongoDB, storage arrays) against CryptKeeper :5696.",
			DefaultTTLD: 365,
			ExtUsages:   []string{"ClientAuth"},
		},
		{
			ID:          ProfileMTLSAccess,
			Name:        "mTLS Access (User / Service)",
			Description: "Mutual-TLS identity certificate for workload-to-workload or operator authentication.",
			DefaultTTLD: 90,
			ExtUsages:   []string{"ClientAuth"},
		},
		{
			ID:          ProfileTLSServer,
			Name:        "TLS Server (HTTPS / gRPC)",
			Description: "Server TLS certificate with DNS and IP Subject Alternative Names.",
			DefaultTTLD: 365,
			ExtUsages:   []string{"ServerAuth"},
		},
		{
			ID:          ProfileCodeSigning,
			Name:        "Code & Artifact Signing",
			Description: "Signs binaries, container images, packages, and release artifacts.",
			DefaultTTLD: 730,
			ExtUsages:   []string{"CodeSigning"},
		},
		{
			ID:          ProfileCustom,
			Name:        "General / Custom X.509",
			Description: "Flexible leaf certificate with both ClientAuth and ServerAuth usages.",
			DefaultTTLD: 365,
			ExtUsages:   []string{"ClientAuth", "ServerAuth"},
		},
	}
}

// Store abstracts IntermediateCA and IssuedCertificate persistence.
type Store interface {
	SaveIntermediate(ca *models.IntermediateCA) error
	UpdateIntermediate(ca *models.IntermediateCA) error
	DeleteIntermediate(id string) error
	GetIntermediate(idOrName string) (*models.IntermediateCA, error)
	ListIntermediates(tenantID string) ([]models.IntermediateCA, error)
	SaveCertificate(cert *models.IssuedCertificate) error
	UpdateCertificate(cert *models.IssuedCertificate) error
	GetCertificate(id string) (*models.IssuedCertificate, error)
	ListCertificates(intermediateID string) ([]models.IssuedCertificate, error)
}

// PostgresStore persists PKI objects in PostgreSQL.
type PostgresStore struct {
	DB *pg.DB
}

func (s *PostgresStore) SaveIntermediate(ca *models.IntermediateCA) error {
	_, err := s.DB.Model(ca).Insert()
	return err
}

func (s *PostgresStore) UpdateIntermediate(ca *models.IntermediateCA) error {
	_, err := s.DB.Model(ca).WherePK().Update()
	return err
}

func (s *PostgresStore) DeleteIntermediate(id string) error {
	_, err := s.DB.Model((*models.IntermediateCA)(nil)).Where("id = ?", id).Delete()
	return err
}

func (s *PostgresStore) GetIntermediate(idOrName string) (*models.IntermediateCA, error) {
	var ca models.IntermediateCA
	err := s.DB.Model(&ca).Where("id = ? OR name = ?", idOrName, idOrName).First()
	if err != nil {
		return nil, err
	}
	return &ca, nil
}

func (s *PostgresStore) ListIntermediates(tenantID string) ([]models.IntermediateCA, error) {
	var cas []models.IntermediateCA
	q := s.DB.Model(&cas).Order("created_at DESC")
	if tenantID != "" && tenantID != "all" {
		q = q.Where("tenant_id = ?", tenantID)
	}
	if err := q.Select(); err != nil {
		return nil, err
	}
	if cas == nil {
		cas = []models.IntermediateCA{}
	}
	return cas, nil
}

func (s *PostgresStore) SaveCertificate(cert *models.IssuedCertificate) error {
	_, err := s.DB.Model(cert).Insert()
	return err
}

func (s *PostgresStore) UpdateCertificate(cert *models.IssuedCertificate) error {
	_, err := s.DB.Model(cert).WherePK().Update()
	return err
}

func (s *PostgresStore) GetCertificate(id string) (*models.IssuedCertificate, error) {
	var c models.IssuedCertificate
	err := s.DB.Model(&c).Where("id = ? OR serial_number = ?", id, id).First()
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *PostgresStore) ListCertificates(intermediateID string) ([]models.IssuedCertificate, error) {
	var certs []models.IssuedCertificate
	q := s.DB.Model(&certs).Order("created_at DESC")
	if intermediateID != "" {
		q = q.Where("intermediate_id = ?", intermediateID)
	}
	if err := q.Select(); err != nil {
		return nil, err
	}
	if certs == nil {
		certs = []models.IssuedCertificate{}
	}
	return certs, nil
}

// MemoryStore is an in-memory PKI store for fast unit tests.
type MemoryStore struct {
	mu    sync.RWMutex
	cas   map[string]*models.IntermediateCA
	certs map[string]*models.IssuedCertificate
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		cas:   make(map[string]*models.IntermediateCA),
		certs: make(map[string]*models.IssuedCertificate),
	}
}

func (m *MemoryStore) SaveIntermediate(ca *models.IntermediateCA) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *ca
	m.cas[ca.ID] = &cp
	return nil
}

func (m *MemoryStore) UpdateIntermediate(ca *models.IntermediateCA) error {
	return m.SaveIntermediate(ca)
}

func (m *MemoryStore) DeleteIntermediate(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.cas, id)
	return nil
}

func (m *MemoryStore) GetIntermediate(idOrName string) (*models.IntermediateCA, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, ca := range m.cas {
		if ca.ID == idOrName || ca.Name == idOrName {
			cp := *ca
			return &cp, nil
		}
	}
	return nil, errors.New("pki: intermediate CA not found")
}

func (m *MemoryStore) ListIntermediates(tenantID string) ([]models.IntermediateCA, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]models.IntermediateCA, 0, len(m.cas))
	for _, ca := range m.cas {
		if tenantID == "" || tenantID == "all" || ca.TenantID == tenantID {
			out = append(out, *ca)
		}
	}
	return out, nil
}

func (m *MemoryStore) SaveCertificate(cert *models.IssuedCertificate) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *cert
	m.certs[cert.ID] = &cp
	return nil
}

func (m *MemoryStore) UpdateCertificate(cert *models.IssuedCertificate) error {
	return m.SaveCertificate(cert)
}

func (m *MemoryStore) GetCertificate(id string) (*models.IssuedCertificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, c := range m.certs {
		if c.ID == id || c.SerialNumber == id {
			cp := *c
			return &cp, nil
		}
	}
	return nil, errors.New("pki: certificate not found")
}

func (m *MemoryStore) ListCertificates(intermediateID string) ([]models.IssuedCertificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]models.IssuedCertificate, 0, len(m.certs))
	for _, c := range m.certs {
		if intermediateID == "" || c.IntermediateID == intermediateID {
			out = append(out, *c)
		}
	}
	return out, nil
}

// ErrSealed is returned when the PKI barrier key has been wiped via Seal().
var ErrSealed = errors.New("pki: barrier is sealed")

// Service manages Intermediate CAs (signed externally) and end-entity X.509 issuance & CRLs.
type Service struct {
	store      Store
	wal        *wal.WAL
	barrierMu  sync.RWMutex
	barrierKey []byte
	sealed     bool
}

func (s *Service) Seal() {
	s.barrierMu.Lock()
	defer s.barrierMu.Unlock()
	for i := range s.barrierKey {
		s.barrierKey[i] = 0
	}
	s.sealed = true
}

func (s *Service) Unseal(newBarrierKey []byte) error {
	if len(newBarrierKey) != 32 {
		return fmt.Errorf("pki: barrier key must be 32 bytes")
	}
	s.barrierMu.Lock()
	defer s.barrierMu.Unlock()
	if len(s.barrierKey) != 32 {
		s.barrierKey = make([]byte, 32)
	}
	copy(s.barrierKey, newBarrierKey)
	s.sealed = false
	return nil
}

func (s *Service) currentBarrierKey() ([]byte, error) {
	s.barrierMu.RLock()
	defer s.barrierMu.RUnlock()
	if s.sealed || len(s.barrierKey) != 32 {
		return nil, ErrSealed
	}
	cp := make([]byte, 32)
	copy(cp, s.barrierKey)
	return cp, nil
}

func DerivePKIBarrierKey(masterMaterial []byte) []byte {
	h := sha256.New()
	h.Write([]byte("cryptkeeper:pki:barrier:v1:"))
	h.Write(masterMaterial)
	return h.Sum(nil)
}

func NewService(store Store, w *wal.WAL, barrierKey []byte) (*Service, error) {
	if len(barrierKey) != 32 {
		return nil, fmt.Errorf("pki: barrier key must be 32 bytes")
	}
	bk := make([]byte, 32)
	copy(bk, barrierKey)
	return &Service{store: store, wal: w, barrierKey: bk}, nil
}

func (s *Service) sealKey(privDER []byte, aad string) ([]byte, error) {
	bk, err := s.currentBarrierKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(bk)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, privDER, []byte(aad)), nil
}

func (s *Service) unsealKey(enc []byte, aad string) (crypto.Signer, error) {
	bk, err := s.currentBarrierKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(bk)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(enc) < ns {
		return nil, errors.New("pki: invalid encrypted key")
	}
	der, err := gcm.Open(nil, enc[:ns], enc[ns:], []byte(aad))
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, errors.New("pki: key does not implement crypto.Signer")
	}
	return signer, nil
}

func generateSigner(alg string) (crypto.Signer, []byte, error) {
	var signer crypto.Signer
	var err error
	switch alg {
	case "", "ECDSA-P256":
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ECDSA-P384":
		signer, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "Ed25519":
		_, priv, e := ed25519.GenerateKey(rand.Reader)
		signer, err = priv, e
	case "RSA-2048":
		signer, err = rsa.GenerateKey(rand.Reader, 2048)
	case "RSA-4096":
		signer, err = rsa.GenerateKey(rand.Reader, 4096)
	default:
		return nil, nil, fmt.Errorf("pki: unsupported key algorithm %q", alg)
	}
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil, nil, err
	}
	return signer, der, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func (s *Service) logWAL(op, resource, actor string, payload map[string]interface{}) {
	if s.wal != nil {
		_, _ = s.wal.Append(op, resource, actor, payload)
	}
}

// GenerateCSRRequest creates an Intermediate CA key pair inside CryptKeeper and outputs a CSR
// to be signed by an external / offline Root CA.
type GenerateCSRRequest struct {
	Name         string `json:"name"`
	CommonName   string `json:"common_name"`
	Organization string `json:"organization"`
	Algorithm    string `json:"algorithm"`
	TenantID     string `json:"tenant_id"`
	CreatedBy    string `json:"created_by"`
}

func (s *Service) GenerateIntermediateCSR(req GenerateCSRRequest) (*models.IntermediateCA, error) {
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.CommonName) == "" {
		return nil, errors.New("pki: name and common_name are required")
	}
	if req.Algorithm == "" {
		req.Algorithm = "ECDSA-P256"
	}
	if req.TenantID == "" {
		req.TenantID = "default"
	}

	signer, privDER, err := generateSigner(req.Algorithm)
	if err != nil {
		return nil, err
	}

	csrTmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   req.CommonName,
			Organization: []string{req.Organization},
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, signer)
	if err != nil {
		return nil, fmt.Errorf("pki: create CSR: %w", err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))

	id := uuid.New().String()
	encKey, err := s.sealKey(privDER, "subca:"+id)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	ca := &models.IntermediateCA{
		ID:                  id,
		TenantID:            req.TenantID,
		Name:                req.Name,
		CommonName:          req.CommonName,
		Organization:        req.Organization,
		Algorithm:           req.Algorithm,
		Status:              "pending_csr",
		CSRPEM:              csrPEM,
		EncryptedPrivateKey: encKey,
		CreatedBy:           req.CreatedBy,
		CreatedAt:           now,
		UpdatedAt:           now,
	}

	s.logWAL("PKI_SUBCA_CSR", "pki/subca/"+ca.Name, req.CreatedBy, map[string]interface{}{
		"id": ca.ID, "common_name": ca.CommonName, "algorithm": ca.Algorithm,
	})
	if err := s.store.SaveIntermediate(ca); err != nil {
		return nil, err
	}
	return ca, nil
}

// ActivateIntermediate uploads the externally signed Intermediate CA certificate (+ Root CA chain)
// for a pending CSR Sub-CA, verifying it matches the stored private key and has IsCA=true.
func (s *Service) ActivateIntermediate(idOrName, signedCertPEM, chainPEM, actor string) (*models.IntermediateCA, error) {
	ca, err := s.store.GetIntermediate(idOrName)
	if err != nil {
		return nil, err
	}

	cert, err := parseCertPEM(signedCertPEM)
	if err != nil {
		return nil, fmt.Errorf("pki: invalid signed certificate PEM: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("pki: uploaded certificate does not have BasicConstraints IsCA=true")
	}

	// Verify public key in signed cert matches our stored private key
	signer, err := s.unsealKey(ca.EncryptedPrivateKey, "subca:"+ca.ID)
	if err != nil {
		return nil, err
	}
	certPubDER, _ := x509.MarshalPKIXPublicKey(cert.PublicKey)
	keyPubDER, _ := x509.MarshalPKIXPublicKey(signer.Public())
	if !bytes.Equal(certPubDER, keyPubDER) {
		return nil, errors.New("pki: signed certificate public key does not match stored Intermediate CA private key")
	}

	now := time.Now().UTC()
	nb := cert.NotBefore
	na := cert.NotAfter
	ca.CertificatePEM = strings.TrimSpace(signedCertPEM)
	ca.ChainPEM = strings.TrimSpace(chainPEM)
	ca.SerialNumber = cert.SerialNumber.Text(16)
	ca.NotBefore = &nb
	ca.NotAfter = &na
	ca.Status = "active"
	ca.UpdatedAt = now

	s.logWAL("PKI_SUBCA_ACTIVATE", "pki/subca/"+ca.Name, actor, map[string]interface{}{
		"id": ca.ID, "serial": ca.SerialNumber,
	})
	if err := s.store.UpdateIntermediate(ca); err != nil {
		return nil, err
	}
	return ca, nil
}

// ImportIntermediate stores an externally generated & signed Intermediate CA (cert + private key + root chain).
type ImportIntermediateRequest struct {
	Name           string `json:"name"`
	TenantID       string `json:"tenant_id"`
	CertificatePEM string `json:"certificate_pem"`
	PrivateKeyPEM  string `json:"private_key_pem"`
	ChainPEM       string `json:"chain_pem"`
	CreatedBy      string `json:"created_by"`
}

func (s *Service) ImportIntermediate(req ImportIntermediateRequest) (*models.IntermediateCA, error) {
	if strings.TrimSpace(req.Name) == "" {
		return nil, errors.New("pki: name is required")
	}
	if req.TenantID == "" {
		req.TenantID = "default"
	}

	cert, err := parseCertPEM(req.CertificatePEM)
	if err != nil {
		return nil, fmt.Errorf("pki: invalid certificate PEM: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("pki: imported certificate must have IsCA=true")
	}

	signer, privDER, alg, err := parsePrivateKeyPEM(req.PrivateKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("pki: invalid private key PEM: %w", err)
	}

	certPubDER, _ := x509.MarshalPKIXPublicKey(cert.PublicKey)
	keyPubDER, _ := x509.MarshalPKIXPublicKey(signer.Public())
	if !bytes.Equal(certPubDER, keyPubDER) {
		return nil, errors.New("pki: certificate and private key do not match")
	}

	id := uuid.New().String()
	encKey, err := s.sealKey(privDER, "subca:"+id)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	nb, na := cert.NotBefore, cert.NotAfter
	org := ""
	if len(cert.Subject.Organization) > 0 {
		org = cert.Subject.Organization[0]
	}

	ca := &models.IntermediateCA{
		ID:                  id,
		TenantID:            req.TenantID,
		Name:                req.Name,
		CommonName:          cert.Subject.CommonName,
		Organization:        org,
		Algorithm:           alg,
		Status:              "active",
		CertificatePEM:      strings.TrimSpace(req.CertificatePEM),
		ChainPEM:            strings.TrimSpace(req.ChainPEM),
		EncryptedPrivateKey: encKey,
		SerialNumber:        cert.SerialNumber.Text(16),
		NotBefore:           &nb,
		NotAfter:            &na,
		CreatedBy:           req.CreatedBy,
		CreatedAt:           now,
		UpdatedAt:           now,
	}

	s.logWAL("PKI_SUBCA_IMPORT", "pki/subca/"+ca.Name, req.CreatedBy, map[string]interface{}{
		"id": ca.ID, "common_name": ca.CommonName, "serial": ca.SerialNumber,
	})
	if err := s.store.SaveIntermediate(ca); err != nil {
		return nil, err
	}
	return ca, nil
}

// CreateDevIntermediate creates a self-signed dev Root CA (discarding root key) + active Intermediate CA
// for quick local testing when no external Root CA is at hand.
func (s *Service) CreateDevIntermediate(name, commonName, org, tenantID, actor string) (*models.IntermediateCA, error) {
	if name == "" {
		name = "dev-subca-" + uuid.New().String()[:6]
	}
	if commonName == "" {
		commonName = "CryptKeeper Dev Intermediate CA"
	}
	if org == "" {
		org = "CryptKeeper"
	}
	if tenantID == "" {
		tenantID = "default"
	}

	// Ephemeral dev Root CA (its private key is NOT stored in CryptKeeper!)
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rootSerial, _ := randomSerial()
	now := time.Now().UTC()
	rootTmpl := &x509.Certificate{
		SerialNumber:          rootSerial,
		Subject:               pkix.Name{CommonName: org + " External Root CA (Dev)", Organization: []string{org}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	rootCert, _ := x509.ParseCertificate(rootDER)
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))

	// Generate Intermediate CA inside CryptKeeper and sign it with the ephemeral dev Root CA
	subCA, err := s.GenerateIntermediateCSR(GenerateCSRRequest{
		Name:         name,
		CommonName:   commonName,
		Organization: org,
		Algorithm:    "ECDSA-P256",
		TenantID:     tenantID,
		CreatedBy:    actor,
	})
	if err != nil {
		return nil, err
	}

	csrBlock, _ := pem.Decode([]byte(subCA.CSRPEM))
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		return nil, err
	}

	subSerial, _ := randomSerial()
	subTmpl := &x509.Certificate{
		SerialNumber:          subSerial,
		Subject:               csr.Subject,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	subDER, err := x509.CreateCertificate(rand.Reader, subTmpl, rootCert, csr.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	subPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: subDER}))

	return s.ActivateIntermediate(subCA.ID, subPEM, rootPEM, actor)
}

// SetIntermediateStatus enables ("active") or disables ("disabled") an Intermediate CA.
// Disabled Sub-CAs are excluded from leaf issuance, KMIP server TLS cert minting, and mTLS client verification.
func (s *Service) SetIntermediateStatus(id, status, actor string) (*models.IntermediateCA, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "active" && status != "disabled" {
		return nil, fmt.Errorf("pki: invalid intermediate status %q (must be active or disabled)", status)
	}
	ca, err := s.store.GetIntermediate(id)
	if err != nil {
		return nil, err
	}
	if status == "active" && strings.TrimSpace(ca.CertificatePEM) == "" {
		return nil, errors.New("pki: cannot activate pending CSR without a signed certificate")
	}
	ca.Status = status
	ca.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateIntermediate(ca); err != nil {
		return nil, err
	}
	s.logWAL("PKI_SUBCA_STATUS", "pki/subca/"+ca.Name, actor, map[string]interface{}{
		"id": ca.ID, "status": status,
	})
	return ca, nil
}

// DeleteIntermediate permanently removes a non-active Intermediate CA record from the store.
func (s *Service) DeleteIntermediate(id, actor string) error {
	ca, err := s.store.GetIntermediate(id)
	if err != nil {
		return err
	}
	if ca.Status == "active" {
		return errors.New("pki: disable the Intermediate CA before deleting it")
	}
	if err := s.store.DeleteIntermediate(ca.ID); err != nil {
		return err
	}
	s.logWAL("PKI_SUBCA_DELETE", "pki/subca/"+ca.Name, actor, map[string]interface{}{
		"id": ca.ID, "common_name": ca.CommonName,
	})
	return nil
}

// IssueCertificateRequest defines parameters for issuing an end-entity X.509 certificate.
type IssueCertificateRequest struct {
	IntermediateID string   `json:"intermediate_id"`
	Profile        string   `json:"profile"` // kmip-client, mtls-access, tls-server, code-signing, custom
	CommonName     string   `json:"common_name"`
	Organization   string   `json:"organization,omitempty"`
	DNSNames       []string `json:"dns_names,omitempty"`
	IPAddresses    []string `json:"ip_addresses,omitempty"`
	TTLDays        int      `json:"ttl_days,omitempty"`
	Algorithm      string   `json:"algorithm,omitempty"` // ECDSA-P256, ECDSA-P384, RSA-2048, Ed25519
	CSRPEM         string            `json:"csr_pem,omitempty"`   // Optional external CSR
	Tags           map[string]string `json:"tags,omitempty"`      // Arbitrary enterprise metadata (app, owner, env, cost_center, asset_id...)
	IssuedBy       string            `json:"issued_by,omitempty"`
}

// IssuedBundle returns the issued certificate, optional private key (when server-generated), and full CA chain.
type IssuedBundle struct {
	Certificate   *models.IssuedCertificate `json:"certificate"`
	PrivateKeyPEM string                    `json:"private_key_pem,omitempty"`
	CAChainPEM    string                    `json:"ca_chain_pem"`
}

func (s *Service) IssueCertificate(req IssueCertificateRequest) (*IssuedBundle, error) {
	ca, err := s.store.GetIntermediate(req.IntermediateID)
	if err != nil {
		return nil, err
	}
	if ca.Status != "active" {
		return nil, fmt.Errorf("pki: intermediate CA %q is %s (must be active)", ca.Name, ca.Status)
	}

	caCert, err := parseCertPEM(ca.CertificatePEM)
	if err != nil {
		return nil, err
	}
	caSigner, err := s.unsealKey(ca.EncryptedPrivateKey, "subca:"+ca.ID)
	if err != nil {
		return nil, err
	}

	if req.Profile == "" {
		req.Profile = ProfileKMIPClient
	}
	if req.TTLDays <= 0 {
		req.TTLDays = 365
	}
	if req.Algorithm == "" {
		req.Algorithm = "ECDSA-P256"
	}

	var leafPub crypto.PublicKey
	var privKeyPEM string
	subject := pkix.Name{
		CommonName: req.CommonName,
	}
	if req.Organization != "" {
		subject.Organization = []string{req.Organization}
	}

	if strings.TrimSpace(req.CSRPEM) != "" {
		block, _ := pem.Decode([]byte(req.CSRPEM))
		if block == nil {
			return nil, errors.New("pki: invalid CSR PEM")
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("pki: parse CSR: %w", err)
		}
		if err := csr.CheckSignature(); err != nil {
			return nil, fmt.Errorf("pki: invalid CSR signature: %w", err)
		}
		leafPub = csr.PublicKey
		if subject.CommonName == "" {
			subject = csr.Subject
		}
		req.DNSNames = append(req.DNSNames, csr.DNSNames...)
	} else {
		if strings.TrimSpace(req.CommonName) == "" {
			return nil, errors.New("pki: common_name is required")
		}
		genAlg := req.Algorithm
		if genAlg == "ECDSA-P256+ML-DSA-65" || genAlg == "ML-DSA-65" {
			genAlg = "ECDSA-P256"
		}
		leafSigner, leafDER, err := generateSigner(genAlg)
		if err != nil {
			return nil, err
		}
		leafPub = leafSigner.Public()
		privKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafDER}))
	}

	var ips []net.IP
	for _, s := range req.IPAddresses {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
			ips = append(ips, ip)
		}
	}

	keyUsage := x509.KeyUsageDigitalSignature
	var extUsages []x509.ExtKeyUsage
	switch req.Profile {
	case ProfileKMIPClient, ProfileMTLSAccess:
		extUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case ProfileTLSServer:
		keyUsage |= x509.KeyUsageKeyEncipherment
		extUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case ProfileCodeSigning:
		extUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	default:
		keyUsage |= x509.KeyUsageKeyEncipherment
		extUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	notAfter := now.AddDate(0, 0, req.TTLDays)

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             now.Add(-2 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              keyUsage,
		ExtKeyUsage:           extUsages,
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              req.DNSNames,
		IPAddresses:           ips,
	}

	// Embed NIST FIPS 204 ML-DSA-65 hybrid signature extension when PQC algorithm is requested
	if req.Algorithm == "ECDSA-P256+ML-DSA-65" || req.Algorithm == "ML-DSA-65" {
		leafPubDER, merr := x509.MarshalPKIXPublicKey(leafPub)
		if merr != nil {
			return nil, fmt.Errorf("pki: marshal leaf pubkey for ML-DSA-65: %w", merr)
		}
		pqcExt, perr := s.buildMLDSA65Extension(ca.ID, fmt.Sprintf("%x", serial), subject.CommonName, notAfter, leafPubDER)
		if perr != nil {
			return nil, perr
		}
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pqcExt)
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, leafPub, caSigner)
	if err != nil {
		return nil, fmt.Errorf("pki: sign certificate: %w", err)
	}
	leafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))

	rec := &models.IssuedCertificate{
		ID:               uuid.New().String(),
		TenantID:         ca.TenantID,
		IntermediateID:   ca.ID,
		IntermediateName: ca.Name,
		Profile:          req.Profile,
		CommonName:       subject.CommonName,
		DNSNames:         req.DNSNames,
		IPAddresses:      req.IPAddresses,
		SerialNumber:     serial.Text(16),
		CertificatePEM:   leafPEM,
		Algorithm:        req.Algorithm,
		Revoked:          false,
		Tags:             req.Tags,
		NotBefore:        tmpl.NotBefore,
		NotAfter:         notAfter,
		IssuedBy:         req.IssuedBy,
		CreatedAt:        now,
	}

	s.logWAL("PKI_CERT_ISSUE", "pki/cert/"+rec.CommonName, req.IssuedBy, map[string]interface{}{
		"id": rec.ID, "serial": rec.SerialNumber, "profile": rec.Profile, "subca": ca.Name,
	})
	if err := s.store.SaveCertificate(rec); err != nil {
		return nil, err
	}

	chain := ca.CertificatePEM
	if ca.ChainPEM != "" {
		chain = strings.TrimSpace(ca.CertificatePEM) + "\n" + strings.TrimSpace(ca.ChainPEM)
	}

	return &IssuedBundle{
		Certificate:   rec,
		PrivateKeyPEM: privKeyPEM,
		CAChainPEM:    chain,
	}, nil
}

// RevokeCertificate revokes an issued certificate so it is included in the Sub-CA's CRL.
func (s *Service) RevokeCertificate(certID, reason, actor string) (*models.IssuedCertificate, error) {
	cert, err := s.store.GetCertificate(certID)
	if err != nil {
		return nil, err
	}
	if reason == "" {
		reason = "cessationOfOperation"
	}
	now := time.Now().UTC()
	cert.Revoked = true
	cert.RevokedAt = &now
	cert.RevocationReason = reason

	s.logWAL("PKI_CERT_REVOKE", "pki/cert/"+cert.CommonName, actor, map[string]interface{}{
		"id": cert.ID, "serial": cert.SerialNumber, "reason": reason,
	})
	if err := s.store.UpdateCertificate(cert); err != nil {
		return nil, err
	}
	return cert, nil
}

// GenerateCRL builds and signs an RFC 5280 X.509 v2 CRL PEM for an Active Intermediate CA.
func (s *Service) GenerateCRL(intermediateID string) (string, error) {
	ca, err := s.store.GetIntermediate(intermediateID)
	if err != nil {
		return "", err
	}
	if ca.Status != "active" {
		return "", fmt.Errorf("pki: intermediate CA %q is not active", ca.Name)
	}
	caCert, err := parseCertPEM(ca.CertificatePEM)
	if err != nil {
		return "", err
	}
	caSigner, err := s.unsealKey(ca.EncryptedPrivateKey, "subca:"+ca.ID)
	if err != nil {
		return "", err
	}

	certs, err := s.store.ListCertificates(ca.ID)
	if err != nil {
		return "", err
	}
	var revoked []x509.RevocationListEntry
	for _, c := range certs {
		if !c.Revoked {
			continue
		}
		sn := new(big.Int)
		sn.SetString(c.SerialNumber, 16)
		revTime := time.Now().UTC()
		if c.RevokedAt != nil {
			revTime = *c.RevokedAt
		}
		revoked = append(revoked, x509.RevocationListEntry{
			SerialNumber:   sn,
			RevocationTime: revTime,
		})
	}

	now := time.Now().UTC()
	crlNum := big.NewInt(now.UnixNano())
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    crlNum,
		ThisUpdate:                now,
		NextUpdate:                now.Add(24 * time.Hour),
		RevokedCertificateEntries: revoked,
	}, caCert, caSigner)
	if err != nil {
		return "", fmt.Errorf("pki: create CRL: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER})), nil
}

func (s *Service) ListIntermediates(tenantID string) ([]models.IntermediateCA, error) {
	return s.store.ListIntermediates(tenantID)
}

func (s *Service) GetIntermediate(idOrName string) (*models.IntermediateCA, error) {
	return s.store.GetIntermediate(idOrName)
}

func (s *Service) ListCertificates(intermediateID string) ([]models.IssuedCertificate, error) {
	return s.store.ListCertificates(intermediateID)
}

// UpdateCertificateTags updates arbitrary enterprise metadata tags on an issued certificate.
func (s *Service) UpdateCertificateTags(id string, tags map[string]string, actor string) (*models.IssuedCertificate, error) {
	cert, err := s.store.GetCertificate(id)
	if err != nil {
		return nil, err
	}
	cert.Tags = tags
	if err := s.store.UpdateCertificate(cert); err != nil {
		return nil, err
	}
	if s.wal != nil {
		_, _ = s.wal.Append("CERT_TAGS_UPDATE", "pki/cert/"+cert.CommonName, actor, map[string]interface{}{
			"cert_id": cert.ID, "tags": tags,
		})
	}
	return cert, nil
}

// VerifyClientCertChain dynamically validates an incoming mTLS client certificate against
// all Active Intermediate CAs (and their external Root chains) stored in CryptKeeper PKI,
// and rejects any certificate that has been revoked.
func (s *Service) VerifyClientCertChain(rawCerts [][]byte, extraRoots *x509.CertPool) error {
	if len(rawCerts) == 0 {
		return errors.New("pki: client certificate required")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("pki: invalid client certificate: %w", err)
	}

	// Reject revoked certificates immediately (fail closed on storage errors)
	serialHex := leaf.SerialNumber.Text(16)
	rec, err := s.store.GetCertificate(serialHex)
	if err == nil && rec.Revoked {
		return fmt.Errorf("pki: client certificate %s (%s) has been revoked", leaf.Subject.CommonName, serialHex)
	}
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "not found") && !strings.Contains(strings.ToLower(err.Error()), "no rows") {
		return fmt.Errorf("pki: unable to verify revocation status: %w", err)
	}

	roots := x509.NewCertPool()
	inters := x509.NewCertPool()
	if extraRoots != nil {
		roots = extraRoots.Clone()
	}

	disabledCAs := make(map[string]bool)
	cas, err := s.store.ListIntermediates("")
	if err == nil {
		for _, ca := range cas {
			if ca.Status != "active" {
				if ca.CertificatePEM != "" {
					if c, pErr := parseCertPEM(ca.CertificatePEM); pErr == nil {
						disabledCAs[string(c.Raw)] = true
					}
				}
				continue
			}
			// Trust active Sub-CA directly (and its external root chain if present)
			if ca.ChainPEM != "" {
				roots.AppendCertsFromPEM([]byte(ca.ChainPEM))
				inters.AppendCertsFromPEM([]byte(ca.CertificatePEM))
			} else if ca.CertificatePEM != "" {
				roots.AppendCertsFromPEM([]byte(ca.CertificatePEM))
			}
		}
	}

	// Include any intermediate certs sent by the client, excluding disabled/revoked Sub-CAs
	for _, raw := range rawCerts[1:] {
		if ic, err := x509.ParseCertificate(raw); err == nil {
			if disabledCAs[string(ic.Raw)] {
				return errors.New("pki: client certificate was issued by a disabled Intermediate CA")
			}
			inters.AddCert(ic)
		}
	}

	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return fmt.Errorf("pki: client cert verification failed: %w", err)
	}
	for _, chain := range chains {
		for _, cert := range chain[1:] {
			if disabledCAs[string(cert.Raw)] {
				return errors.New("pki: client certificate chain includes a disabled Intermediate CA")
			}
		}
	}
	return nil
}

func parseCertPEM(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parsePrivateKeyPEM(keyPEM string) (crypto.Signer, []byte, string, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, nil, "", errors.New("no PEM block found")
	}
	var parsed interface{}
	var err error
	if parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
		if ec, e2 := x509.ParseECPrivateKey(block.Bytes); e2 == nil {
			parsed = ec
		} else if rk, e3 := x509.ParsePKCS1PrivateKey(block.Bytes); e3 == nil {
			parsed = rk
		} else {
			return nil, nil, "", err
		}
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, nil, "", errors.New("unsupported private key type")
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil, nil, "", err
	}
	alg := "ECDSA-P256"
	switch k := signer.(type) {
	case *rsa.PrivateKey:
		alg = fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PrivateKey:
		alg = "ECDSA-" + k.Curve.Params().Name
	case ed25519.PrivateKey:
		alg = "Ed25519"
	}
	return signer, der, alg, nil
}
