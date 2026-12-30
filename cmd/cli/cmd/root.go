package cmd

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

// Global CLI flags
var (
	flagURL      string
	flagToken    string
	flagProfile  string
	flagOutput   string
	flagInsecure bool
	flagCACert   string
)

// ProfileCredentials holds persisted authentication state for a single CLI profile.
type ProfileCredentials struct {
	URL        string `json:"url"`
	Token      string `json:"token"`
	Username   string `json:"username,omitempty"`
	AuthMethod string `json:"auth_method,omitempty"` // password, token, browser, sso
	Insecure   bool   `json:"insecure,omitempty"`
	CACert     string `json:"cacert,omitempty"`
	SavedAt    string `json:"saved_at,omitempty"`
}

// CredentialStore maps profile names (default: "default") to their saved sessions.
type CredentialStore struct {
	ActiveProfile string                        `json:"active_profile,omitempty"`
	Profiles      map[string]ProfileCredentials `json:"profiles"`
}

var rootCmd = &cobra.Command{
	Use:   "cryptkeeper-cli",
	Short: "CryptKeeper CLI — Post-Quantum KMS, PKI, Secrets Vault, Transform & Encrypted WAL",
	Long: `cryptkeeper-cli manages CryptKeeper servers over HTTPS.

Authenticate once with:
  cryptkeeper-cli auth login --url http://cryptkeeper.local

Credentials are stored in ~/.cryptkeeper/credentials.json (mode 0600).
For CI/CD, set CRYPTKEEPER_URL and CRYPTKEEPER_TOKEN.`,
	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() {
	rootCmd.PersistentFlags().StringVar(&flagURL, "url", "", "CryptKeeper server URL (overrides CRYPTKEEPER_URL and saved profile)")
	rootCmd.PersistentFlags().StringVar(&flagToken, "token", "", "Bearer JWT or Service Token (overrides CRYPTKEEPER_TOKEN and saved profile)")
	rootCmd.PersistentFlags().StringVar(&flagProfile, "profile", "", "Named credential profile (default: active profile or \"default\")")
	rootCmd.PersistentFlags().StringVarP(&flagOutput, "output", "o", "table", "Output format: table or json")
	rootCmd.PersistentFlags().BoolVar(&flagInsecure, "insecure", false, "Skip TLS certificate verification (local dev only)")
	rootCmd.PersistentFlags().StringVar(&flagCACert, "cacert", "", "Path to PEM CA certificate bundle for verifying server TLS")
}

// Execute runs the root Cobra command.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func credentialsPath() (string, error) {
	if custom := os.Getenv("CRYPTKEEPER_CREDENTIALS_FILE"); custom != "" {
		return custom, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".cryptkeeper", "credentials.json"), nil
}

func loadCredentialStore() (*CredentialStore, error) {
	p, err := credentialsPath()
	if err != nil {
		return &CredentialStore{Profiles: map[string]ProfileCredentials{}}, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &CredentialStore{Profiles: map[string]ProfileCredentials{}}, nil
		}
		return &CredentialStore{Profiles: map[string]ProfileCredentials{}}, err
	}
	var store CredentialStore
	if err := json.Unmarshal(raw, &store); err != nil {
		return &CredentialStore{Profiles: map[string]ProfileCredentials{}}, err
	}
	if store.Profiles == nil {
		store.Profiles = map[string]ProfileCredentials{}
	}
	return &store, nil
}

func saveCredentialStore(store *CredentialStore) error {
	p, err := credentialsPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(p, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Chmod(p, 0o600)
}

func activeProfileName(store *CredentialStore) string {
	if flagProfile != "" {
		return flagProfile
	}
	if env := os.Getenv("CRYPTKEEPER_PROFILE"); env != "" {
		return env
	}
	if store != nil && store.ActiveProfile != "" {
		return store.ActiveProfile
	}
	return "default"
}

func resolvedSession() (url, token, cacert string, insecure bool) {
	store, _ := loadCredentialStore()
	prof := store.Profiles[activeProfileName(store)]

	url = prof.URL
	if env := os.Getenv("CRYPTKEEPER_URL"); env != "" {
		url = env
	}
	if flagURL != "" {
		url = flagURL
	}
	if url == "" {
		url = "https://localhost:8000"
	}
	url = strings.TrimRight(url, "/")

	token = prof.Token
	if env := os.Getenv("CRYPTKEEPER_TOKEN"); env != "" {
		token = env
	}
	if flagToken != "" {
		token = flagToken
	}

	cacert = prof.CACert
	if env := os.Getenv("CRYPTKEEPER_CACERT"); env != "" {
		cacert = env
	}
	if flagCACert != "" {
		cacert = flagCACert
	}

	insecure = prof.Insecure
	if env := strings.ToLower(os.Getenv("CRYPTKEEPER_INSECURE")); env == "1" || env == "true" {
		insecure = true
	}
	if flagInsecure {
		insecure = true
	}
	return url, token, cacert, insecure
}

func buildHTTPClient(cacert string, insecure bool) (*http.Client, error) {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure, //nolint:gosec // explicit opt-in via --insecure or dev profile
	}
	if cacert != "" {
		pemBytes, err := os.ReadFile(cacert)
		if err != nil {
			return nil, fmt.Errorf("read --cacert %q: %w", cacert, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("invalid PEM certificates in %q", cacert)
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}, nil
}

func doAPI(method, path string, body interface{}) ([]byte, error) {
	baseURL, token, cacert, insecure := resolvedSession()
	return doAPIWith(baseURL, token, cacert, insecure, method, path, body)
}

func doAPIWith(baseURL, token, cacert string, insecure bool, method, path string, body interface{}) ([]byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(baseURL, "/")+"/api"+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client, err := buildHTTPClient(cacert, insecure)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("unauthorized (HTTP 401): run `cryptkeeper-cli auth login` or set CRYPTKEEPER_TOKEN")
	}
	if resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	return raw, nil
}

func wantsJSON() bool {
	return strings.EqualFold(strings.TrimSpace(flagOutput), "json")
}

func printPrettyJSON(raw []byte) {
	var v interface{}
	if err := json.Unmarshal(raw, &v); err != nil {
		fmt.Println(string(raw))
		return
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(out))
}

func printTable(headers []string, rows [][]string) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(headers, "\t"))
	for _, row := range rows {
		fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	_ = tw.Flush()
}

func maskToken(tok string) string {
	if len(tok) <= 10 {
		if tok == "" {
			return "(none)"
		}
		return "****"
	}
	return tok[:6] + "..." + tok[len(tok)-4:]
}

func shortDate(iso string) string {
	if len(iso) >= 10 {
		return iso[:10]
	}
	return iso
}
