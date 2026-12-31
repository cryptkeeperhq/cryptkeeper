package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type secretItem struct {
	Key     string `json:"key"`
	Value   string `json:"value"`
	Version int    `json:"version"`
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

type agentClient struct {
	addr  string
	token string
	http  *http.Client
}

func (c *agentClient) doJSON(method, path string, body interface{}, out interface{}) error {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, strings.TrimRight(c.addr, "/")+path, r)
	if err != nil {
		return err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s -> HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
	if out != nil && len(rawResp) > 0 {
		return json.Unmarshal(rawResp, out)
	}
	return nil
}

func (c *agentClient) syncNamespaces(namespaces []string, outDir string) error {
	allSecrets := map[string]string{}
	var envLines []string

	for _, ns := range namespaces {
		ns = strings.TrimSpace(ns)
		if ns == "" {
			continue
		}
		var list []secretItem
		if err := c.doJSON(http.MethodGet, "/api/secrets?path="+url.QueryEscape(ns), nil, &list); err != nil {
			return fmt.Errorf("list secrets(%s): %w", ns, err)
		}
		for _, item := range list {
			var detail secretItem
			if err := c.doJSON(http.MethodGet, fmt.Sprintf("/api/secrets/version?path=%s&key=%s", url.QueryEscape(ns), url.QueryEscape(item.Key)), nil, &detail); err != nil {
				log.Printf("[agent] warn: fetch %s/%s: %v", ns, item.Key, err)
				continue
			}
			safeKey := filepath.Base(strings.ReplaceAll(detail.Key, "\\", "/"))
			if safeKey == "." || safeKey == ".." || safeKey == "" {
				log.Printf("[agent] warn: skipping unsafe secret key %q", detail.Key)
				continue
			}
			safeName := strings.ReplaceAll(strings.Trim(ns, "/")+"_"+safeKey, "/", "_")
			if err := atomicWriteFile(filepath.Join(outDir, safeKey), []byte(detail.Value), 0600); err != nil {
				return err
			}
			allSecrets[ns+"/"+detail.Key] = detail.Value
			envLines = append(envLines, fmt.Sprintf("%s=%q", strings.ToUpper(strings.ReplaceAll(safeName, "-", "_")), detail.Value))
		}
	}

	if len(allSecrets) > 0 {
		jsonBytes, _ := json.MarshalIndent(allSecrets, "", "  ")
		if err := atomicWriteFile(filepath.Join(outDir, "secrets.json"), jsonBytes, 0600); err != nil {
			return err
		}
		if err := atomicWriteFile(filepath.Join(outDir, "secrets.env"), []byte(strings.Join(envLines, "\n")+"\n"), 0600); err != nil {
			return err
		}
	}
	log.Printf("[agent] synced %d secret(s) from %d namespace(s) -> %s", len(allSecrets), len(namespaces), outDir)
	return nil
}

func (c *agentClient) enrollACMECert(domains []string, pqcHybrid bool, certsDir string) error {
	var orderResp struct {
		Order struct {
			ID string `json:"id"`
		} `json:"order"`
	}
	if err := c.doJSON(http.MethodPost, "/api/acme/new-order", map[string]interface{}{
		"domains": domains,
	}, &orderResp); err != nil {
		return fmt.Errorf("acme new-order: %w", err)
	}

	var finResp struct {
		Bundle struct {
			Certificate struct {
				CertificatePEM string `json:"certificate_pem"`
			} `json:"certificate"`
			PrivateKeyPEM string `json:"private_key_pem"`
			CAChainPEM    string `json:"ca_chain_pem"`
		} `json:"bundle"`
	}
	if err := c.doJSON(http.MethodPost, "/api/acme/finalize/"+orderResp.Order.ID, map[string]interface{}{
		"pqc_hybrid": pqcHybrid,
	}, &finResp); err != nil {
		return fmt.Errorf("acme finalize: %w", err)
	}

	if err := atomicWriteFile(filepath.Join(certsDir, "tls.crt"), []byte(finResp.Bundle.Certificate.CertificatePEM), 0644); err != nil {
		return err
	}
	if err := atomicWriteFile(filepath.Join(certsDir, "tls.key"), []byte(finResp.Bundle.PrivateKeyPEM), 0600); err != nil {
		return err
	}
	if err := atomicWriteFile(filepath.Join(certsDir, "ca.crt"), []byte(finResp.Bundle.CAChainPEM), 0644); err != nil {
		return err
	}
	log.Printf("[agent] enrolled ACME v2 cert for %v (pqc_hybrid=%v) -> %s", domains, pqcHybrid, certsDir)
	return nil
}

func main() {
	addr := flag.String("addr", envOr("CK_ADDR", "https://localhost:8000"), "CryptKeeper server URL")
	token := flag.String("token", envOr("CK_TOKEN", ""), "CryptKeeper Machine API Token (ck_tok_...)")
	workloadRule := flag.String("workload-rule", envOr("CK_WORKLOAD_RULE", ""), "Workload Identity trust rule name (uses K8s SA JWT when --token is empty)")
	workloadJWTFile := flag.String("workload-jwt-file", envOr("CK_WORKLOAD_JWT_FILE", "/var/run/secrets/kubernetes.io/serviceaccount/token"), "Path to projected ServiceAccount / OIDC JWT")
	namespacesRaw := flag.String("namespaces", envOr("CK_NAMESPACES", ""), "Comma-separated secret namespaces to sync")
	secretsDir := flag.String("secrets-dir", envOr("CK_SECRETS_DIR", "/var/run/cryptkeeper/secrets"), "Output directory for synced secrets")
	acmeDomainsRaw := flag.String("acme-domains", envOr("CK_ACME_DOMAINS", ""), "Comma-separated DNS names for ACME v2 TLS cert enrollment")
	pqcHybrid := flag.Bool("pqc-hybrid", envOr("CK_PQC_HYBRID", "true") == "true", "Request NIST FIPS 204 ML-DSA-65 Hybrid X.509 cert")
	certsDir := flag.String("certs-dir", envOr("CK_CERTS_DIR", "/var/run/cryptkeeper/certs"), "Output directory for enrolled TLS certs")
	interval := flag.Duration("interval", 30*time.Second, "Sync interval in sidecar mode")
	once := flag.Bool("once", envOr("CK_ONCE", "false") == "true", "Run once and exit (Kubernetes initContainer mode)")
	caCertFile := flag.String("ca-cert", envOr("CK_CA_CERT", ""), "Optional PEM CA bundle for verifying CryptKeeper server TLS")
	insecure := flag.Bool("insecure", envOr("CK_INSECURE_TLS", "false") == "true", "Skip TLS verification (local dev only)")
	flag.Parse()

	tlsCfg := &tls.Config{InsecureSkipVerify: *insecure}
	if *caCertFile != "" {
		pemData, err := os.ReadFile(*caCertFile)
		if err != nil {
			log.Fatalf("[agent] failed to read --ca-cert %s: %v", *caCertFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			log.Fatalf("[agent] no valid CA certificates in %s", *caCertFile)
		}
		tlsCfg.RootCAs = pool
	}

	client := &agentClient{
		addr:  *addr,
		token: *token,
		http: &http.Client{
			Timeout:   15 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
		},
	}

	// Zero-secret Kubernetes Workload Identity exchange when --workload-rule is configured
	refreshWorkloadToken := func() error {
		if *token != "" || *workloadRule == "" {
			return nil
		}
		jwtBytes, err := os.ReadFile(*workloadJWTFile)
		if err != nil {
			return fmt.Errorf("read workload jwt %s: %w", *workloadJWTFile, err)
		}
		var resp struct {
			Token string `json:"token"`
		}
		if err := client.doJSON("POST", "/api/auth/workload/login", map[string]string{
			"rule": *workloadRule,
			"jwt":  strings.TrimSpace(string(jwtBytes)),
		}, &resp); err != nil {
			return fmt.Errorf("workload identity exchange: %w", err)
		}
		client.token = resp.Token
		return nil
	}

	var namespaces []string
	for _, s := range strings.Split(*namespacesRaw, ",") {
		if t := strings.TrimSpace(s); t != "" {
			namespaces = append(namespaces, t)
		}
	}
	var acmeDomains []string
	for _, s := range strings.Split(*acmeDomainsRaw, ",") {
		if t := strings.TrimSpace(s); t != "" {
			acmeDomains = append(acmeDomains, t)
		}
	}

	certEnrolled := false
	runCycle := func() error {
		if err := refreshWorkloadToken(); err != nil {
			return err
		}
		if len(namespaces) > 0 {
			if err := client.syncNamespaces(namespaces, *secretsDir); err != nil {
				return err
			}
		}
		if len(acmeDomains) > 0 && !certEnrolled {
			if err := client.enrollACMECert(acmeDomains, *pqcHybrid, *certsDir); err != nil {
				return err
			}
			certEnrolled = true
		}
		return nil
	}

	log.Printf("[agent] CryptKeeper Sidecar Agent starting (addr=%s, once=%v, interval=%s)", *addr, *once, *interval)
	if err := runCycle(); err != nil {
		log.Printf("[agent] initial sync error: %v", err)
		if *once {
			os.Exit(1)
		}
	}
	if *once {
		return
	}

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for range ticker.C {
		if err := runCycle(); err != nil {
			log.Printf("[agent] sync error: %v", err)
		}
	}
}
