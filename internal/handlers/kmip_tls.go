package handlers

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/config"
	"github.com/cryptkeeperhq/cryptkeeper/internal/pki"
)

// kmipCertManager dynamically supplies the KMIP server's TLS certificate via
// tls.Config.GetCertificate so Day-1 PKI activation immediately switches KMIP
// from bootstrap certs to a Corporate/PKI-signed server certificate with ZERO
// pod restarts and automatic renewal before expiry.
type kmipCertManager struct {
	cfg    *config.Config
	pkiSvc *pki.Service

	mu           sync.RWMutex
	cachedCert   *tls.Certificate
	cachedExpiry time.Time
	cachedFromCA string // Intermediate CA ID that signed cachedCert ("" if static fallback)
	staticCert   *tls.Certificate
}

func newKMIPCertManager(cfg *config.Config, pkiSvc *pki.Service) *kmipCertManager {
	m := &kmipCertManager{
		cfg:    cfg,
		pkiSvc: pkiSvc,
	}
	if cfg.KMIP.CertFile != "" && cfg.KMIP.KeyFile != "" {
		if c, err := tls.LoadX509KeyPair(cfg.KMIP.CertFile, cfg.KMIP.KeyFile); err == nil {
			m.staticCert = &c
		}
	}
	return m
}

// Invalidate drops any cached PKI-issued KMIP server certificate so the next
// TLS handshake immediately mints a fresh certificate from the current active Sub-CA.
func (m *kmipCertManager) Invalidate() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.cachedCert = nil
	m.cachedExpiry = time.Time{}
	m.cachedFromCA = ""
	m.mu.Unlock()
}

// GetCertificate implements tls.Config.GetCertificate.
func (m *kmipCertManager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	mode := strings.ToLower(strings.TrimSpace(m.cfg.KMIP.TLSMode))
	if mode == "" {
		mode = "auto-pki"
	}

	// Pattern B: Explicit static server certificate (e.g. cert-manager / mounted K8s Secret)
	if mode == "static" {
		if m.staticCert != nil {
			return m.staticCert, nil
		}
		c, err := tls.LoadX509KeyPair(m.cfg.KMIP.CertFile, m.cfg.KMIP.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("kmip: load static server cert: %w", err)
		}
		return &c, nil
	}

	// Fast path: return cached PKI-issued cert if still valid (> 7 days remaining)
	m.mu.RLock()
	if m.cachedCert != nil && m.cachedFromCA != "" && time.Until(m.cachedExpiry) > 7*24*time.Hour {
		c := m.cachedCert
		m.mu.RUnlock()
		return c, nil
	}
	m.mu.RUnlock()

	// Slow path: acquire write lock and issue from an active PKI Sub-CA
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cachedCert != nil && m.cachedFromCA != "" && time.Until(m.cachedExpiry) > 7*24*time.Hour {
		return m.cachedCert, nil
	}

	cert, expiry, caID, err := issueKMIPServerCert(m.cfg, m.pkiSvc)
	if err == nil {
		m.cachedCert = cert
		m.cachedExpiry = expiry
		m.cachedFromCA = caID
		if m.cfg.Logger != nil {
			m.cfg.Logger.Info("KMIP server certificate dynamically issued from CryptKeeper PKI",
				"intermediate_id", caID, "expires_at", expiry.Format(time.RFC3339))
		}
		return cert, nil
	}

	// In production, refuse to silently fall back to a throwaway self-signed bootstrap cert.
	if m.cfg.IsProduction() {
		return nil, fmt.Errorf("kmip: no usable active PKI intermediate CA (%v); activate a Sub-CA or set kmip.tls_mode=static", err)
	}

	// In development, fall back to static bootstrap cert until a Sub-CA is activated
	if m.staticCert != nil {
		return m.staticCert, nil
	}
	return nil, err
}

// issueKMIPServerCert mints the KMIP server's own TLS certificate from an active
// CryptKeeper PKI Intermediate CA (skipping any stale/undecryptable Sub-CAs).
func issueKMIPServerCert(cfg *config.Config, pkiSvc *pki.Service) (*tls.Certificate, time.Time, string, error) {
	cas, err := pkiSvc.ListIntermediates("")
	if err != nil {
		return nil, time.Time{}, "", fmt.Errorf("list intermediates: %w", err)
	}

	host := cfg.KMIP.Host
	dnsSet := map[string]bool{
		"localhost":         true,
		"cryptkeeper":       true,
		"cryptkeeper.local": true,
	}
	ipSet := map[string]bool{
		"127.0.0.1": true,
		"::1":       true,
	}
	addSAN := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || s == "0.0.0.0" || s == "::" {
			return
		}
		if net.ParseIP(s) != nil {
			ipSet[s] = true
		} else {
			dnsSet[s] = true
		}
	}
	addSAN(host)
	for _, s := range cfg.KMIP.ServerSANs {
		addSAN(s)
	}
	dnsNames := make([]string, 0, len(dnsSet))
	for d := range dnsSet {
		dnsNames = append(dnsNames, d)
	}
	ips := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	cn := host
	if cn == "" || cn == "0.0.0.0" {
		cn = "cryptkeeper"
	}

	var lastErr error
	for _, ca := range cas {
		if ca.Status != "active" {
			continue
		}
		bundle, err := pkiSvc.IssueCertificate(pki.IssueCertificateRequest{
			IntermediateID: ca.ID,
			Profile:        pki.ProfileTLSServer,
			CommonName:     cn,
			Organization:   "CryptKeeper",
			DNSNames:       dnsNames,
			IPAddresses:    ips,
			TTLDays:        30, // Short-lived, auto-renewed by GetCertificate at 7d remaining
			Algorithm:      "ECDSA-P256",
			IssuedBy:       "cryptkeeper-kmip-tls",
			Tags:           map[string]string{"purpose": "kmip-server"},
		})
		if err != nil {
			lastErr = err
			continue
		}
		certPEM := strings.TrimSpace(bundle.Certificate.CertificatePEM) + "\n" + strings.TrimSpace(bundle.CAChainPEM)
		cert, err := tls.X509KeyPair([]byte(certPEM), []byte(bundle.PrivateKeyPEM))
		if err != nil {
			lastErr = err
			continue
		}
		return &cert, bundle.Certificate.NotAfter, ca.ID, nil
	}

	if lastErr != nil {
		return nil, time.Time{}, "", fmt.Errorf("issue KMIP server certificate: %w", lastErr)
	}
	return nil, time.Time{}, "", fmt.Errorf("no active intermediate CA in PKI")
}

// buildKMIPTLSConfig constructs the KMIP TLS configuration using dynamic GetCertificate
// hot-swap and dynamic PKI Sub-CA + CRL client certificate verification.
func buildKMIPTLSConfig(cfg *config.Config, pkiSvc *pki.Service, certMgr *kmipCertManager) *tls.Config {
	var caPool *x509.CertPool
	if cfg.KMIP.CaFile != "" {
		if caPEM, err := os.ReadFile(cfg.KMIP.CaFile); err == nil {
			caPool = x509.NewCertPool()
			caPool.AppendCertsFromPEM(caPEM)
		}
	}
	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: certMgr.GetCertificate,
	}
	if cfg.KMIP.RequireClientCert {
		// Leave ClientCAs nil so the CertificateRequest accepts certs issued by
		// any dynamically added PKI Sub-CA; VerifyPeerCertificate enforces strict
		// chain, ClientAuth EKU, and live RFC 5280 CRL revocation.
		tlsCfg.ClientAuth = tls.RequireAnyClientCert
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return pkiSvc.VerifyClientCertChain(rawCerts, caPool)
		}
	} else {
		tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		tlsCfg.ClientCAs = caPool
	}
	return tlsCfg
}
