// Package client provides a lightweight, zero-dependency Go SDK for CryptKeeper
// supporting Workload Identity token exchange, KMS encrypt/decrypt, high-throughput
// client-side envelope encryption (with DEK caching), Secrets Vault bulk ingestion,
// and Dynamic Short-Lived Database Credentials.
package client

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Client is a concurrency-safe CryptKeeper API client.
type Client struct {
	baseURL    string
	httpClient *http.Client

	mu           sync.RWMutex
	token        string
	dekCache     map[string]cachedDEK
	decryptCache map[string]cachedDEK
	dekTTL       time.Duration
}

type cachedDEK struct {
	raw        []byte
	wrappedCT  string
	expiresAt  time.Time
}

// Option customizes a Client.
type Option func(*Client)

// WithHTTPClient overrides the underlying *http.Client (e.g. custom CA / TLS config).
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithDEKCacheTTL sets how long client-side envelope encryption caches a generated DEK
// in memory before requesting a fresh DEK wrap from KMS (default 5 minutes).
func WithDEKCacheTTL(d time.Duration) Option {
	return func(c *Client) {
		c.dekTTL = d
	}
}

// New creates a new CryptKeeper SDK client.
func New(baseURL, token string, opts ...Option) *Client {
	c := &Client{
		baseURL:      strings.TrimRight(baseURL, "/"),
		token:        strings.TrimSpace(token),
		httpClient:   &http.Client{Timeout: 15 * time.Second},
		dekCache:     make(map[string]cachedDEK),
		decryptCache: make(map[string]cachedDEK),
		dekTTL:       5 * time.Minute,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// LoginWithWorkloadJWT exchanges a Kubernetes Projected ServiceAccount JWT or GitHub Actions
// OIDC JWT for a short-lived scoped CryptKeeper token via Workload Identity Federation.
func (c *Client) LoginWithWorkloadJWT(ctx context.Context, rule, externalJWT string) (time.Time, error) {
	var resp struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/auth/workload/login", map[string]string{
		"rule": rule,
		"jwt":  externalJWT,
	}, &resp, false); err != nil {
		return time.Time{}, err
	}
	c.mu.Lock()
	c.token = resp.Token
	c.mu.Unlock()
	exp, _ := time.Parse(time.RFC3339, resp.ExpiresAt)
	return exp, nil
}

// GetSecret fetches and decrypts a single secret value from a KV namespace.
func (c *Client) GetSecret(ctx context.Context, path, key string) (string, error) {
	u := fmt.Sprintf("/api/secrets/version?path=%s&key=%s", url.QueryEscape(path), url.QueryEscape(key))
	var resp struct {
		Value string `json:"value"`
	}
	if err := c.doJSON(ctx, http.MethodGet, u, nil, &resp, true); err != nil {
		return "", err
	}
	return resp.Value, nil
}

// GetSecretsBundle fetches all latest decrypted secrets in a namespace in one HTTP call.
func (c *Client) GetSecretsBundle(ctx context.Context, path string) (map[string]string, error) {
	u := "/api/secrets/bundle?path=" + url.QueryEscape(path)
	var out map[string]string
	if err := c.doJSON(ctx, http.MethodGet, u, nil, &out, true); err != nil {
		return nil, err
	}
	return out, nil
}

// Encrypt encrypts plaintext remotely using a CryptKeeper KMS key.
func (c *Client) Encrypt(ctx context.Context, keyID string, plaintext []byte) (string, error) {
	var resp struct {
		Ciphertext string `json:"ciphertext"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/kms/keys/"+url.PathEscape(keyID)+"/encrypt", map[string]string{
		"plaintext": string(plaintext),
	}, &resp, true)
	return resp.Ciphertext, err
}

// Decrypt decrypts versioned ciphertext remotely using a CryptKeeper KMS key.
func (c *Client) Decrypt(ctx context.Context, keyID, ciphertext string) ([]byte, error) {
	var resp struct {
		Plaintext string `json:"plaintext"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/kms/keys/"+url.PathEscape(keyID)+"/decrypt", map[string]string{
		"ciphertext": ciphertext,
	}, &resp, true)
	if err != nil {
		return nil, err
	}
	return []byte(resp.Plaintext), nil
}

// EnvelopeBlob is a self-describing client-side envelope-encrypted payload.
type EnvelopeBlob struct {
	Version    int    `json:"v"`
	KeyID      string `json:"kid"`
	WrappedDEK string `json:"wdek"`
	Nonce      string `json:"iv"`
	Ciphertext string `json:"ct"`
}

// EnvelopeEncrypt encrypts plaintext locally with a 256-bit AES-GCM Data Encryption Key (DEK)
// whose wrapped form is protected by the CryptKeeper KMS key `kekID`. When DEK caching is enabled,
// high-throughput workloads avoid per-record KMS network round-trips.
func (c *Client) EnvelopeEncrypt(ctx context.Context, kekID string, plaintext, aad []byte) (*EnvelopeBlob, error) {
	dek, wrappedDEK, err := c.getOrCreateDEK(ctx, kekID)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(dek)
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
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	return &EnvelopeBlob{
		Version:    1,
		KeyID:      kekID,
		WrappedDEK: wrappedDEK,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// EnvelopeDecrypt unwraps the DEK via CryptKeeper KMS (with optional TTL cache) and decrypts the local AES-256-GCM payload.
func (c *Client) EnvelopeDecrypt(ctx context.Context, blob *EnvelopeBlob, aad []byte) ([]byte, error) {
	if blob == nil || blob.Version != 1 || blob.WrappedDEK == "" || blob.KeyID == "" {
		return nil, errors.New("client: invalid envelope blob")
	}
	dek, err := c.unwrapDEK(ctx, blob.KeyID, blob.WrappedDEK)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(blob.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(blob.Ciphertext)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("client: invalid GCM nonce length %d (expected %d)", len(nonce), gcm.NonceSize())
	}
	return gcm.Open(nil, nonce, ct, aad)
}

func (c *Client) unwrapDEK(ctx context.Context, keyID, wrappedDEK string) ([]byte, error) {
	cacheKey := keyID + "|" + wrappedDEK
	now := time.Now()
	if c.dekTTL > 0 {
		c.mu.RLock()
		if cached, ok := c.decryptCache[cacheKey]; ok && now.Before(cached.expiresAt) {
			raw := make([]byte, len(cached.raw))
			copy(raw, cached.raw)
			c.mu.RUnlock()
			return raw, nil
		}
		c.mu.RUnlock()
	}
	dekB64, err := c.Decrypt(ctx, keyID, wrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("client: unwrap DEK: %w", err)
	}
	dek, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(dekB64)))
	if err != nil {
		return nil, fmt.Errorf("client: decode DEK: %w", err)
	}
	if c.dekTTL > 0 {
		cp := make([]byte, len(dek))
		copy(cp, dek)
		c.mu.Lock()
		c.decryptCache[cacheKey] = cachedDEK{raw: cp, expiresAt: now.Add(c.dekTTL)}
		c.mu.Unlock()
	}
	return dek, nil
}

func (c *Client) getOrCreateDEK(ctx context.Context, kekID string) ([]byte, string, error) {
	now := time.Now()
	if c.dekTTL > 0 {
		c.mu.RLock()
		if cached, ok := c.dekCache[kekID]; ok && now.Before(cached.expiresAt) {
			raw := make([]byte, len(cached.raw))
			copy(raw, cached.raw)
			wrapped := cached.wrappedCT
			c.mu.RUnlock()
			return raw, wrapped, nil
		}
		c.mu.RUnlock()
	}

	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, "", err
	}
	wrapped, err := c.Encrypt(ctx, kekID, []byte(base64.StdEncoding.EncodeToString(raw)))
	if err != nil {
		return nil, "", fmt.Errorf("client: wrap DEK with %s: %w", kekID, err)
	}
	if c.dekTTL > 0 {
		cp := make([]byte, 32)
		copy(cp, raw)
		c.mu.Lock()
		c.dekCache[kekID] = cachedDEK{raw: cp, wrappedCT: wrapped, expiresAt: now.Add(c.dekTTL)}
		c.mu.Unlock()
	}
	return raw, wrapped, nil
}

// DynamicDBCreds holds a short-lived ephemeral database credential lease.
type DynamicDBCreds struct {
	LeaseID   string    `json:"lease_id"`
	RoleName  string    `json:"role_name"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	Database  string    `json:"database"`
	ExpiresAt time.Time `json:"expires_at"`
}

// MintDBCredentials requests short-lived dynamic PostgreSQL credentials for `roleName`.
func (c *Client) MintDBCredentials(ctx context.Context, roleName string) (*DynamicDBCreds, error) {
	var out DynamicDBCreds
	if err := c.doJSON(ctx, http.MethodPost, "/api/db/roles/"+url.PathEscape(roleName)+"/creds", nil, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body interface{}, out interface{}, auth bool) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth {
		c.mu.RLock()
		tok := c.token
		c.mu.RUnlock()
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("cryptkeeper HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}
