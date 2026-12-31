package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEnvelopeEncryptDecrypt_WithDEKCache(t *testing.T) {
	var kmsEncryptCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/kms/keys/app-kek/encrypt":
			kmsEncryptCalls.Add(1)
			var body struct {
				Plaintext string `json:"plaintext"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"ciphertext": "ck:v1:" + base64.StdEncoding.EncodeToString([]byte(body.Plaintext)),
			})
		case r.URL.Path == "/api/kms/keys/app-kek/decrypt":
			var body struct {
				Ciphertext string `json:"ciphertext"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(body.Ciphertext, "ck:v1:"))
			_ = json.NewEncoder(w).Encode(map[string]string{"plaintext": string(raw)})
		case r.URL.Path == "/api/secrets/bundle":
			_ = json.NewEncoder(w).Encode(map[string]string{"DB_PASS": "s3cr3t", "API_KEY": "k123"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "ck_tok_test", WithDEKCacheTTL(time.Minute))
	ctx := context.Background()

	// Two envelope encryptions should hit KMS only once due to DEK caching
	b1, err := c.EnvelopeEncrypt(ctx, "app-kek", []byte("record-one"), []byte("tenant:a"))
	if err != nil {
		t.Fatalf("EnvelopeEncrypt 1: %v", err)
	}
	b2, err := c.EnvelopeEncrypt(ctx, "app-kek", []byte("record-two"), []byte("tenant:b"))
	if err != nil {
		t.Fatalf("EnvelopeEncrypt 2: %v", err)
	}
	if kmsEncryptCalls.Load() != 1 {
		t.Fatalf("expected 1 KMS wrap call with DEK cache, got %d", kmsEncryptCalls.Load())
	}

	p1, err := c.EnvelopeDecrypt(ctx, b1, []byte("tenant:a"))
	if err != nil || string(p1) != "record-one" {
		t.Fatalf("EnvelopeDecrypt 1: %q err=%v", string(p1), err)
	}
	p2, err := c.EnvelopeDecrypt(ctx, b2, []byte("tenant:b"))
	if err != nil || string(p2) != "record-two" {
		t.Fatalf("EnvelopeDecrypt 2: %q err=%v", string(p2), err)
	}

	bundle, err := c.GetSecretsBundle(ctx, "/projects/app")
	if err != nil || bundle["DB_PASS"] != "s3cr3t" {
		t.Fatalf("GetSecretsBundle: %v err=%v", bundle, err)
	}
}
