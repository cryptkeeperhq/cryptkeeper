package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
)

func TestExternalRootToSubCAIssuanceAndCRL(t *testing.T) {
	w, err := wal.Open(t.TempDir(), wal.DeriveKey([]byte("pki-test")))
	if err != nil {
		t.Fatalf("wal.Open: %v", err)
	}
	defer w.Close()

	svc, err := NewService(NewMemoryStore(), w, DerivePKIBarrierKey([]byte("pki-test")))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// 1. Simulate Customer's External Offline Root CA (lives completely outside CryptKeeper)
	extRootKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	extRootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Acme Corp Offline Root CA", Organization: []string{"Acme Corp"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(20, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	extRootDER, _ := x509.CreateCertificate(rand.Reader, extRootTmpl, extRootTmpl, &extRootKey.PublicKey, extRootKey)
	extRootCert, _ := x509.ParseCertificate(extRootDER)
	extRootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: extRootDER}))

	// 2. CryptKeeper generates Intermediate CA keypair & outputs PKCS#10 CSR
	subCA, err := svc.GenerateIntermediateCSR(GenerateCSRRequest{
		Name:         "acme-kmip-subca",
		CommonName:   "Acme KMIP & Workload Issuing CA",
		Organization: "Acme Corp",
		Algorithm:    "ECDSA-P256",
		CreatedBy:    "admin",
	})
	if err != nil || subCA.Status != "pending_csr" {
		t.Fatalf("GenerateIntermediateCSR: status=%s err=%v", subCA.Status, err)
	}

	// 3. External Root CA signs the CSR offline
	csrBlock, _ := pem.Decode([]byte(subCA.CSRPEM))
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificateRequest: %v", err)
	}
	subTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               csr.Subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	signedSubDER, err := x509.CreateCertificate(rand.Reader, subTmpl, extRootCert, csr.PublicKey, extRootKey)
	if err != nil {
		t.Fatalf("sign Sub-CA externally: %v", err)
	}
	signedSubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signedSubDER}))

	// 4. Upload signed Intermediate CA + External Root chain into CryptKeeper -> Active!
	activeSubCA, err := svc.ActivateIntermediate(subCA.ID, signedSubPEM, extRootPEM, "admin")
	if err != nil || activeSubCA.Status != "active" {
		t.Fatalf("ActivateIntermediate: %v", err)
	}

	// 5. Issue a KMIP Client mTLS cert & a Code Signing cert from the Sub-CA
	kmipBundle, err := svc.IssueCertificate(IssueCertificateRequest{
		IntermediateID: activeSubCA.ID,
		Profile:        ProfileKMIPClient,
		CommonName:     "vsphere-cluster-01",
		Organization:   "Acme Corp",
		TTLDays:        365,
		IssuedBy:       "admin",
	})
	if err != nil || kmipBundle.PrivateKeyPEM == "" {
		t.Fatalf("IssueCertificate(kmip-client): %v", err)
	}

	codeBundle, err := svc.IssueCertificate(IssueCertificateRequest{
		IntermediateID: activeSubCA.ID,
		Profile:        ProfileCodeSigning,
		CommonName:     "acme-release-signer",
		TTLDays:        730,
		IssuedBy:       "admin",
	})
	if err != nil {
		t.Fatalf("IssueCertificate(code-signing): %v", err)
	}

	// Verify the issued KMIP client cert chains all the way up to the external Offline Root CA!
	roots := x509.NewCertPool()
	roots.AddCert(extRootCert)
	inters := x509.NewCertPool()
	inters.AppendCertsFromPEM([]byte(activeSubCA.CertificatePEM))

	leafCert, _ := parseCertPEM(kmipBundle.Certificate.CertificatePEM)
	if _, err := leafCert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("KMIP client cert failed X.509 chain verification against external root: %v", err)
	}

	// 6. Revoke the code signing cert and generate signed X.509 v2 CRL
	if _, err := svc.RevokeCertificate(codeBundle.Certificate.ID, "keyCompromise", "admin"); err != nil {
		t.Fatalf("RevokeCertificate: %v", err)
	}
	crlPEM, err := svc.GenerateCRL(activeSubCA.ID)
	if err != nil {
		t.Fatalf("GenerateCRL: %v", err)
	}
	crlBlock, _ := pem.Decode([]byte(crlPEM))
	crl, err := x509.ParseRevocationList(crlBlock.Bytes)
	if err != nil || len(crl.RevokedCertificateEntries) != 1 {
		t.Fatalf("expected 1 revoked cert in CRL, got %d err=%v", len(crl.RevokedCertificateEntries), err)
	}

	// Verify WAL integrity
	if res := w.Verify(); !res.Valid || res.RecordsChecked != 5 {
		t.Fatalf("WAL verification failed: %+v", res)
	}
}
