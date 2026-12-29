package backends

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func testBarrierKey() []byte {
	h := sha256.Sum256([]byte("test-backend-barrier"))
	return h[:]
}

func TestRegistryBuiltInsAndWrapUnwrap(t *testing.T) {
	reg, err := NewRegistry(testBarrierKey())
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	if len(reg.List()) != 2 {
		t.Fatalf("expected 2 built-in backends (postgres, memory), got %d", len(reg.List()))
	}

	for _, id := range []string{"postgres", "memory"} {
		p, err := reg.Get(id)
		if err != nil {
			t.Fatalf("Get(%s): %v", id, err)
		}
		if err := p.HealthCheck(context.Background()); err != nil {
			t.Fatalf("HealthCheck(%s): %v", id, err)
		}
		ct, err := p.WrapKEK(context.Background(), []byte("32-byte-secret-dek-material-1234"), []byte("aad"))
		if err != nil {
			t.Fatalf("WrapKEK(%s): %v", id, err)
		}
		pt, err := p.UnwrapKEK(context.Background(), ct, []byte("aad"))
		if err != nil || string(pt) != "32-byte-secret-dek-material-1234" {
			t.Fatalf("UnwrapKEK(%s) mismatch: got %q err=%v", id, pt, err)
		}
	}
}

func TestCloudProvidersWithMockHTTPServers(t *testing.T) {
	reg, _ := NewRegistry(testBarrierKey())
	ctx := context.Background()

	// Mock AWS KMS server
	awsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Amz-Target")
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch target {
		case "TrentService.DescribeKey":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"KeyMetadata": map[string]string{"KeyId": "arn:aws:kms:us-east-1:123:key/abc"}})
		case "TrentService.Encrypt":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"CiphertextBlob": body["Plaintext"]})
		case "TrentService.Decrypt":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"Plaintext": body["CiphertextBlob"]})
		}
	}))
	defer awsSrv.Close()

	awsProv, err := reg.RegisterFromConfig("aws-1", "AWS Prod KMS", TypeAWSKMS, "Prod CMK", "default", map[string]string{
		"region":            "us-east-1",
		"key_id":            "alias/test",
		"access_key_id":     "AKIAEXAMPLE",
		"secret_access_key": "SECRETEXAMPLE",
		"endpoint":          awsSrv.URL,
	})
	if err != nil {
		t.Fatalf("Register AWS: %v", err)
	}
	if err := awsProv.HealthCheck(ctx); err != nil {
		t.Fatalf("AWS HealthCheck: %v", err)
	}
	ct, err := awsProv.WrapKEK(ctx, []byte("my-dek"), nil)
	if err != nil {
		t.Fatalf("AWS WrapKEK: %v", err)
	}
	pt, err := awsProv.UnwrapKEK(ctx, ct, nil)
	if err != nil || !bytes.Equal(pt, []byte("my-dek")) {
		t.Fatalf("AWS UnwrapKEK mismatch: %q err=%v", pt, err)
	}

	// Mock Azure Key Vault / Managed HSM server
	azSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]string{"key": "ok"})
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]string{"value": body["value"]})
	}))
	defer azSrv.Close()

	azProv, err := reg.RegisterFromConfig("az-hsm-1", "Azure Managed HSM", TypeAzureHSM, "FIPS 140-3", "default", map[string]string{
		"vault_url":    azSrv.URL,
		"key_name":     "root-kek",
		"access_token": "mock-token",
	})
	if err != nil {
		t.Fatalf("Register Azure HSM: %v", err)
	}
	if err := azProv.HealthCheck(ctx); err != nil {
		t.Fatalf("Azure HSM HealthCheck: %v", err)
	}
	azCT, err := azProv.WrapKEK(ctx, []byte("az-dek"), nil)
	if err != nil {
		t.Fatalf("Azure WrapKEK: %v", err)
	}
	azPT, err := azProv.UnwrapKEK(ctx, azCT, nil)
	if err != nil || !bytes.Equal(azPT, []byte("az-dek")) {
		t.Fatalf("Azure UnwrapKEK mismatch: %q err=%v", azPT, err)
	}

	// Mock GCP Cloud KMS server
	gcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]string{"name": "projects/p/locations/global/keyRings/r/cryptoKeys/k"})
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if pt, ok := body["plaintext"]; ok {
			_ = json.NewEncoder(w).Encode(map[string]string{"ciphertext": pt})
		} else {
			_ = json.NewEncoder(w).Encode(map[string]string{"plaintext": body["ciphertext"]})
		}
	}))
	defer gcpSrv.Close()

	gcpProv, err := reg.RegisterFromConfig("gcp-1", "GCP Cloud KMS", TypeGCPKMS, "Global Ring", "default", map[string]string{
		"key_resource": "projects/p/locations/global/keyRings/r/cryptoKeys/k",
		"access_token": "mock-gcp-token",
		"endpoint":     gcpSrv.URL,
	})
	if err != nil {
		t.Fatalf("Register GCP: %v", err)
	}
	if err := gcpProv.HealthCheck(ctx); err != nil {
		t.Fatalf("GCP HealthCheck: %v", err)
	}
	gcpCT, err := gcpProv.WrapKEK(ctx, []byte("gcp-dek"), []byte("aad"))
	if err != nil {
		t.Fatalf("GCP WrapKEK: %v", err)
	}
	gcpPT, err := gcpProv.UnwrapKEK(ctx, gcpCT, []byte("aad"))
	if err != nil || !bytes.Equal(gcpPT, []byte("gcp-dek")) {
		t.Fatalf("GCP UnwrapKEK mismatch: %q err=%v", gcpPT, err)
	}
	_ = base64.StdEncoding
}
