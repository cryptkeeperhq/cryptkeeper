package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/config"
	"github.com/cryptkeeperhq/cryptkeeper/internal/pki"
)

func makeSelfSignedCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func TestKMIPCertManager_HotSwapAndProductionGuard(t *testing.T) {
	pkiSvc, err := pki.NewService(pki.NewMemoryStore(), nil, pki.DerivePKIBarrierKey([]byte("test-master-material")))
	if err != nil {
		t.Fatalf("new pki service: %v", err)
	}

	staticBootstrap := makeSelfSignedCert(t, "bootstrap-static")

	// 1. In production + auto-pki with no active Sub-CA, refuse static fallback
	prodCfg := &config.Config{}
	prodCfg.Env = "production"
	prodCfg.KMIP.TLSMode = "auto-pki"
	prodMgr := newKMIPCertManager(prodCfg, pkiSvc)
	prodMgr.staticCert = &staticBootstrap
	if _, err := prodMgr.GetCertificate(nil); err == nil {
		t.Fatalf("expected error in production auto-pki with no active Sub-CA, got nil")
	}

	// 2. In development + auto-pki with no active Sub-CA, fall back to static bootstrap cert
	devCfg := &config.Config{}
	devCfg.Env = "development"
	devCfg.KMIP.TLSMode = "auto-pki"
	devCfg.KMIP.ServerSANs = []string{"kmip.corp.example.com", "10.20.30.40"}
	devMgr := newKMIPCertManager(devCfg, pkiSvc)
	devMgr.staticCert = &staticBootstrap

	got, err := devMgr.GetCertificate(nil)
	if err != nil {
		t.Fatalf("dev fallback failed: %v", err)
	}
	parsed, _ := x509.ParseCertificate(got.Certificate[0])
	if parsed.Subject.CommonName != "bootstrap-static" {
		t.Fatalf("expected bootstrap-static fallback, got CN=%q", parsed.Subject.CommonName)
	}

	// 3. Activate a Dev Sub-CA and call Invalidate() -> next handshake hot-swaps to PKI-issued cert with custom SANs
	ca, err := pkiSvc.CreateDevIntermediate("corp-subca", "Corp Issuing Sub-CA", "Acme", "default", "admin")
	if err != nil {
		t.Fatalf("CreateDevIntermediate: %v", err)
	}
	devMgr.Invalidate()

	swapped, err := devMgr.GetCertificate(nil)
	if err != nil {
		t.Fatalf("hot-swap GetCertificate failed: %v", err)
	}
	leaf, err := x509.ParseCertificate(swapped.Certificate[0])
	if err != nil {
		t.Fatalf("parse swapped leaf: %v", err)
	}
	if leaf.Issuer.CommonName != "Corp Issuing Sub-CA" {
		t.Fatalf("expected issuer 'Corp Issuing Sub-CA', got %q", leaf.Issuer.CommonName)
	}
	foundDNS := false
	for _, d := range leaf.DNSNames {
		if d == "kmip.corp.example.com" {
			foundDNS = true
		}
	}
	if !foundDNS {
		t.Fatalf("expected custom SAN kmip.corp.example.com in %v", leaf.DNSNames)
	}

	// 4. Static mode always returns static cert even when an active Sub-CA exists
	staticCfg := &config.Config{}
	staticCfg.Env = "production"
	staticCfg.KMIP.TLSMode = "static"
	staticMgr := newKMIPCertManager(staticCfg, pkiSvc)
	staticMgr.staticCert = &staticBootstrap
	gotStatic, err := staticMgr.GetCertificate(nil)
	if err != nil {
		t.Fatalf("static mode failed: %v", err)
	}
	staticLeaf, _ := x509.ParseCertificate(gotStatic.Certificate[0])
	if staticLeaf.Subject.CommonName != "bootstrap-static" {
		t.Fatalf("expected static cert in static mode, got CN=%q", staticLeaf.Subject.CommonName)
	}

	// 5. Disable Sub-CA -> production auto-pki refuses again after Invalidate()
	if _, err := pkiSvc.SetIntermediateStatus(ca.ID, "disabled", "admin"); err != nil {
		t.Fatalf("SetIntermediateStatus(disabled): %v", err)
	}
	prodMgr.Invalidate()
	if _, err := prodMgr.GetCertificate(nil); err == nil {
		t.Fatalf("expected error after disabling sole Sub-CA in production")
	}

	// 6. Re-enable, verify deleting an active Sub-CA is rejected, then disable and delete
	if _, err := pkiSvc.SetIntermediateStatus(ca.ID, "active", "admin"); err != nil {
		t.Fatalf("SetIntermediateStatus(active): %v", err)
	}
	if err := pkiSvc.DeleteIntermediate(ca.ID, "admin"); err == nil {
		t.Fatalf("expected error deleting active Sub-CA without disabling first")
	}
	if _, err := pkiSvc.SetIntermediateStatus(ca.ID, "disabled", "admin"); err != nil {
		t.Fatalf("SetIntermediateStatus(disabled): %v", err)
	}
	if err := pkiSvc.DeleteIntermediate(ca.ID, "admin"); err != nil {
		t.Fatalf("DeleteIntermediate: %v", err)
	}
	remaining, _ := pkiSvc.ListIntermediates("")
	if len(remaining) != 0 {
		t.Fatalf("expected 0 intermediates after delete, got %d", len(remaining))
	}
}
