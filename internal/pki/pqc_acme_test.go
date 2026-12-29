package pki

import (
	"testing"

	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
)

func TestPQCHybridCertificateAndACMEv2(t *testing.T) {
	w, err := wal.Open(t.TempDir(), wal.DeriveKey([]byte("pki-pqc-test")))
	if err != nil {
		t.Fatalf("wal.Open: %v", err)
	}
	defer w.Close()

	svc, err := NewService(NewMemoryStore(), w, DerivePKIBarrierKey([]byte("pki-pqc-test")))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	subCA, err := svc.CreateDevIntermediate("pqc-subca", "CryptKeeper PQC Sub-CA", "CryptKeeper", "default", "admin")
	if err != nil {
		t.Fatalf("CreateDevIntermediate: %v", err)
	}

	// 1. Issue ECDSA-P256 + NIST FIPS 204 ML-DSA-65 Hybrid Certificate
	bundle, err := svc.IssueCertificate(IssueCertificateRequest{
		IntermediateID: subCA.ID,
		Profile:        ProfileTLSServer,
		CommonName:     "pqc-api.internal.local",
		DNSNames:       []string{"pqc-api.internal.local"},
		Algorithm:      "ECDSA-P256+ML-DSA-65",
		TTLDays:        90,
		IssuedBy:       "admin",
	})
	if err != nil {
		t.Fatalf("IssueCertificate(PQC Hybrid): %v", err)
	}

	valid, detail, err := svc.VerifyPQCHybridCertificate(bundle.Certificate.ID)
	if err != nil || !valid {
		t.Fatalf("VerifyPQCHybridCertificate failed: valid=%v detail=%q err=%v", valid, detail, err)
	}

	// 2. ACME v2 Auto-Enrollment Order -> Finalize (with PQC Hybrid enabled)
	acme := NewACMEEngine(svc)
	if nonce := acme.NewNonce(); nonce == "" {
		t.Fatal("expected non-empty ACME Replay-Nonce")
	}
	order, err := acme.CreateOrder([]string{"k8s-ingress.internal.local"})
	if err != nil {
		t.Fatalf("ACME CreateOrder: %v", err)
	}
	finalOrder, acmeBundle, err := acme.FinalizeOrder(order.ID, "", subCA.ID, true)
	if err != nil {
		t.Fatalf("ACME FinalizeOrder: %v", err)
	}
	if finalOrder.Status != "valid" || acmeBundle.Certificate.CommonName != "k8s-ingress.internal.local" {
		t.Fatalf("unexpected ACME finalized order: %+v", finalOrder)
	}
	valid2, _, err := svc.VerifyPQCHybridCertificate(acmeBundle.Certificate.ID)
	if err != nil || !valid2 {
		t.Fatalf("ACME PQC Hybrid cert verification failed: valid=%v err=%v", valid2, err)
	}
}
