package handlers

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/cryptkeeperhq/cryptkeeper/config"
	"github.com/cryptkeeperhq/cryptkeeper/internal/pki"
)

// issueKMIPServerCert mints the KMIP server's own TLS certificate from
// CryptKeeper's PKI (tls-server profile on the first active intermediate),
// so clients verify the server against the same CA chain that issued their
// client certificates. Without this, the KMIP listener presents whatever
// static files the config points at (in dev, the scripts/generate_certificates.sh
// throwaway CA), and a verifying client fails with UnknownIssuer because the
// server certificate belongs to a different PKI than the client certificates.
//
// The certificate is issued fresh at every boot: issued private keys are
// returned exactly once by the PKI and never persisted, so reuse across
// restarts is impossible by design. Each issuance is recorded in the PKI
// and the WAL like any other certificate. SANs always cover localhost and
// both loopback addresses, plus the configured KMIP host.
func issueKMIPServerCert(cfg *config.Config, pkiSvc *pki.Service) (*tls.Certificate, error) {
	cas, err := pkiSvc.ListIntermediates("")
	if err != nil {
		return nil, fmt.Errorf("list intermediates: %w", err)
	}
	activeID := ""
	for _, ca := range cas {
		if ca.Status == "active" {
			activeID = ca.ID
			break
		}
	}
	if activeID == "" {
		return nil, fmt.Errorf("no active intermediate CA in PKI")
	}

	host := cfg.KMIP.Host
	dnsNames := []string{"localhost"}
	if host != "" && host != "localhost" && net.ParseIP(host) == nil {
		dnsNames = append(dnsNames, host)
	}
	ips := []string{"127.0.0.1", "::1"}
	if ip := net.ParseIP(host); ip != nil && host != "127.0.0.1" && host != "::1" {
		ips = append(ips, host)
	}
	cn := host
	if cn == "" {
		cn = "localhost"
	}

	bundle, err := pkiSvc.IssueCertificate(pki.IssueCertificateRequest{
		IntermediateID: activeID,
		Profile:        pki.ProfileTLSServer,
		CommonName:     cn,
		Organization:   "CryptKeeper",
		DNSNames:       dnsNames,
		IPAddresses:    ips,
		TTLDays:        365,
		Algorithm:      "ECDSA-P256",
		IssuedBy:       "cryptkeeper-bootstrap",
		Tags:           map[string]string{"purpose": "kmip-server"},
	})
	if err != nil {
		return nil, fmt.Errorf("issue KMIP server certificate: %w", err)
	}
	certPEM := strings.TrimSpace(bundle.Certificate.CertificatePEM) + "\n" + strings.TrimSpace(bundle.CAChainPEM)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(bundle.PrivateKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("build KMIP server key pair: %w", err)
	}
	return &cert, nil
}

// buildKMIPTLSConfig mirrors the dynamic-PKI TLS wiring kmip.Server.Start
// applies in its file-based path (RequireAnyClientCert with ClientCAs left
// nil, VerifyPeerCertificate delegating to the PKI), but presents the
// PKI-issued server certificate instead of the configured cert files.
func buildKMIPTLSConfig(cfg *config.Config, pkiSvc *pki.Service, serverCert *tls.Certificate) *tls.Config {
	var caPool *x509.CertPool
	if cfg.KMIP.CaFile != "" {
		if caPEM, err := os.ReadFile(cfg.KMIP.CaFile); err == nil {
			caPool = x509.NewCertPool()
			caPool.AppendCertsFromPEM(caPEM)
		}
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*serverCert},
	}
	if cfg.KMIP.RequireClientCert {
		// Leave ClientCAs nil so the CertificateRequest accepts certs issued
		// by any dynamically added PKI Sub-CA; VerifyPeerCertificate enforces
		// chain, ClientAuth EKU, and live revocation. Same contract as Start.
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
