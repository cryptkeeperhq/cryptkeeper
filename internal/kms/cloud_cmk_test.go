package kms

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cryptkeeperhq/cryptkeeper/internal/kms/backends"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
)

func TestAWSKMSCloudNativeAndBYOKLifecycle(t *testing.T) {
	// Generate a mock AWS RSA-2048 wrapping key for GetParametersForImport
	wrapKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen wrap key: %v", err)
	}
	wrapPubDER, _ := x509.MarshalPKIXPublicKey(&wrapKey.PublicKey)

	var mu sync.Mutex
	var calls []string
	keySeq := 0

	mockAWS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Amz-Target")
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)

		mu.Lock()
		calls = append(calls, target)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch target {
		case "TrentService.CreateKey":
			mu.Lock()
			keySeq++
			id := fmt.Sprintf("11111111-2222-3333-4444-%012d", keySeq)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"KeyMetadata": map[string]interface{}{
					"KeyId": id,
					"Arn":   "arn:aws:kms:us-east-1:123456789012:key/" + id,
				},
			})
		case "TrentService.GetParametersForImport":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"KeyId":       body["KeyId"],
				"PublicKey":   base64.StdEncoding.EncodeToString(wrapPubDER),
				"ImportToken": base64.StdEncoding.EncodeToString([]byte("mock-import-token")),
			})
		case "TrentService.CreateAlias",
			"TrentService.ImportKeyMaterial",
			"TrentService.EnableKey",
			"TrentService.DisableKey",
			"TrentService.RotateKeyOnDemand",
			"TrentService.DeleteImportedKeyMaterial",
			"TrentService.ScheduleKeyDeletion":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{})
		default:
			http.Error(w, "unexpected target: "+target, http.StatusBadRequest)
		}
	}))
	defer mockAWS.Close()

	svc, err := NewService(NewMemoryStore(), nil, make([]byte, 32))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	_, err = svc.Registry().RegisterFromConfig("aws-s3-prod", "AWS Prod S3 KMS", backends.TypeAWSKMS, "Mock AWS KMS", "default", map[string]string{
		"region":              "us-east-1",
		"access_key_id":       "AKIAIOSFODNN7EXAMPLE",
		"secret_access_key":   "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"endpoint":            mockAWS.URL,
		"pending_window_days": "7",
	})
	if err != nil {
		t.Fatalf("register aws backend: %v", err)
	}

	// 1. Cloud-Native CMK created Pre-Active -> Activate -> Rotate -> Deactivate -> Destroy
	k1, err := svc.CreateKey(CreateKeyRequest{
		Name:         "s3-analytics-bucket-cmk",
		Algorithm:    AlgAES256GCM,
		BackendID:    "aws-s3-prod",
		KeyMode:      "cloud-native",
		InitialState: models.KeyStatePreActive,
		Tags:         map[string]string{"bucket": "prod-analytics", "owner": "data-eng"},
		CreatedBy:    "api-server",
	})
	if err != nil {
		t.Fatalf("CreateKey cloud-native: %v", err)
	}
	if !strings.HasPrefix(k1.ExternalRef, "arn:aws:kms:us-east-1:123456789012:key/") {
		t.Fatalf("expected AWS ARN in ExternalRef, got %q", k1.ExternalRef)
	}
	if k1.State != models.KeyStatePreActive {
		t.Fatalf("expected Pre-Active state, got %s", k1.State)
	}

	if _, err := svc.SetKeyState(k1.ID, models.KeyStateActive, "admin"); err != nil {
		t.Fatalf("Activate CMK: %v", err)
	}
	if _, err := svc.RotateKey(k1.ID, "admin"); err != nil {
		t.Fatalf("Rotate CMK: %v", err)
	}
	if _, err := svc.SetKeyState(k1.ID, models.KeyStateDeactivated, "admin"); err != nil {
		t.Fatalf("Deactivate CMK: %v", err)
	}
	if _, err := svc.SetKeyState(k1.ID, models.KeyStateDestroyed, "admin"); err != nil {
		t.Fatalf("Destroy CMK: %v", err)
	}

	// 2. Cloud-BYOK CMK + Compromised instant kill-switch
	k2, err := svc.CreateKey(CreateKeyRequest{
		Name:      "s3-pii-byok-cmk",
		Algorithm: AlgAES256GCM,
		BackendID: "aws-s3-prod",
		KeyMode:   "cloud-byok",
		CreatedBy: "api-server",
	})
	if err != nil {
		t.Fatalf("CreateKey cloud-byok: %v", err)
	}
	if k2.KeyMode != "cloud-byok" || !strings.HasPrefix(k2.ExternalRef, "arn:aws:kms:") {
		t.Fatalf("unexpected BYOK key metadata: %+v", k2)
	}
	if _, err := svc.SetKeyState(k2.ID, models.KeyStateCompromised, "secops"); err != nil {
		t.Fatalf("Compromised kill-switch: %v", err)
	}

	expectedOps := []string{
		"TrentService.CreateKey",
		"TrentService.CreateAlias",
		"TrentService.DisableKey",
		"TrentService.EnableKey",
		"TrentService.RotateKeyOnDemand",
		"TrentService.DisableKey",
		"TrentService.ScheduleKeyDeletion",
		"TrentService.CreateKey",
		"TrentService.CreateAlias",
		"TrentService.GetParametersForImport",
		"TrentService.ImportKeyMaterial",
		"TrentService.DeleteImportedKeyMaterial",
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != len(expectedOps) {
		t.Fatalf("AWS call sequence mismatch:\ngot:  %v\nwant: %v", calls, expectedOps)
	}
	for i, want := range expectedOps {
		if calls[i] != want {
			t.Fatalf("AWS call[%d]: got %s, want %s", i, calls[i], want)
		}
	}
}

func TestAzureKeyVaultCMKLifecycle(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	verSeq := 0
	var serverURL string

	mockAzure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/create"):
			mu.Lock()
			verSeq++
			v := fmt.Sprintf("ver%d", verSeq)
			mu.Unlock()
			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/keys/"), "/create")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"key": map[string]interface{}{
					"kid": fmt.Sprintf("%s/keys/%s/%s", serverURL, name, v),
				},
			})
		case r.Method == http.MethodPatch:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"attributes": map[string]bool{"enabled": false}})
		case r.Method == http.MethodDelete:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"deletedDate": 1700000000})
		default:
			http.Error(w, "unexpected: "+r.Method+" "+r.URL.Path, http.StatusBadRequest)
		}
	}))
	defer mockAzure.Close()
	serverURL = mockAzure.URL

	svc, err := NewService(NewMemoryStore(), nil, make([]byte, 32))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	_, err = svc.Registry().RegisterFromConfig("azure-blob-prod", "Azure Prod Key Vault", backends.TypeAzureKMS, "Mock Azure KV", "default", map[string]string{
		"vault_url":    mockAzure.URL,
		"access_token": "mock-bearer-token",
	})
	if err != nil {
		t.Fatalf("register azure backend: %v", err)
	}

	// Create -> Rotate (updates versioned kid URL) -> Deactivate -> Destroy
	k, err := svc.CreateKey(CreateKeyRequest{
		Name:      "blob-storage-cmk",
		Algorithm: AlgRSA2048,
		BackendID: "azure-blob-prod",
		KeyMode:   "cloud-native",
		CreatedBy: "api-server",
	})
	if err != nil {
		t.Fatalf("CreateKey azure: %v", err)
	}
	if !strings.HasSuffix(k.ExternalRef, "/keys/blob-storage-cmk/ver1") {
		t.Fatalf("unexpected Azure kid URL: %q", k.ExternalRef)
	}

	rotated, err := svc.RotateKey(k.ID, "admin")
	if err != nil {
		t.Fatalf("RotateKey azure: %v", err)
	}
	if !strings.HasSuffix(rotated.ExternalRef, "/keys/blob-storage-cmk/ver2") {
		t.Fatalf("expected rotated Azure kid URL ver2, got %q", rotated.ExternalRef)
	}

	if _, err := svc.SetKeyState(k.ID, models.KeyStateDeactivated, "admin"); err != nil {
		t.Fatalf("Deactivate azure: %v", err)
	}
	if _, err := svc.SetKeyState(k.ID, models.KeyStateDestroyed, "admin"); err != nil {
		t.Fatalf("Destroy azure: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 4 {
		t.Fatalf("expected 4 Azure API calls, got %v", calls)
	}
}
