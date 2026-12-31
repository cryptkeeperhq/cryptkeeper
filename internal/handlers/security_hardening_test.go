package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cryptkeeperhq/cryptkeeper/internal/crypt"
	"github.com/cryptkeeperhq/cryptkeeper/internal/kms"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
	"github.com/gorilla/mux"
)

func TestAllRoutesRequireAuthOrAllowlist(t *testing.T) {
	h := &Handler{
		Features: NewFeatureManager(nil),
		JWTKey:   []byte("test-jwt-secret-key-for-unit-tests"),
	}
	router := h.NewHandler()

	// Explicit, audited allowlist of routes intentionally accessible without a Bearer token.
	publicAllowlist := map[string]bool{
		"/healthz":                         true,
		"/readyz":                          true,
		"/metrics":                         true,
		"/api/openapi.json":                true,
		"/api/register":                    true,
		"/api/auth/user":                   true,
		"/api/auth/workload/login":         true,
		"/api/auth/oidc/providers":         true,
		"/api/auth/oidc/{id}/login":        true,
		"/api/auth/oidc/{id}/callback":     true,
		"/api/auth/oidc/{id}/exchange":     true,
		"/api/acme/directory":              true,
		"/api/acme/new-nonce":              true,
		"/api/access-shared-link/{linkID}": true,
	}

	// Verify deleted legacy endpoints are truly gone.
	for _, gone := range []string{"/api/certificates", "/api/certificates/ca", "/api/approles", "/api/auth/role"} {
		req := httptest.NewRequest(http.MethodPost, gone, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("legacy endpoint %s should be removed, got HTTP %d", gone, rec.Code)
		}
	}

	checked := 0
	err := router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		tmpl, err := route.GetPathTemplate()
		if err != nil || tmpl == "" {
			return nil
		}
		methods, err := route.GetMethods()
		if err != nil || len(methods) == 0 {
			return nil
		}
		if publicAllowlist[tmpl] {
			return nil
		}
		// Replace path variables with dummy values so mux matches the route.
		samplePath := tmpl
		for strings.Contains(samplePath, "{") {
			start := strings.Index(samplePath, "{")
			end := strings.Index(samplePath, "}")
			if end <= start {
				break
			}
			samplePath = samplePath[:start] + "test-id" + samplePath[end+1:]
		}
		for _, m := range methods {
			req := httptest.NewRequest(m, samplePath, nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("route %s %s (template %s) allowed unauthenticated access: got HTTP %d", m, samplePath, tmpl, rec.Code)
			}
			checked++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("router.Walk: %v", err)
	}
	if checked < 40 {
		t.Fatalf("expected >= 40 authenticated routes checked, got %d", checked)
	}
}

func TestSealWipesBarrierAndBlocksRequests(t *testing.T) {
	bk := kms.DeriveBarrierKey([]byte("test-barrier-material"))
	kmsSvc, err := kms.NewService(kms.NewMemoryStore(), nil, bk)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	key, err := kmsSvc.CreateKey(kms.CreateKeyRequest{
		Name:      "seal-test-key",
		Algorithm: kms.AlgAES256GCM,
		BackendID: "memory",
		CreatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	h := &Handler{KMS: kmsSvc}
	guarded := h.RequireUnsealed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Unsealed -> HTTP 200 and KMS encrypt works
	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when unsealed, got %d", rec.Code)
	}
	ct, _, err := kmsSvc.Encrypt(key.ID, []byte("secret-payload"), nil)
	if err != nil {
		t.Fatalf("Encrypt while unsealed: %v", err)
	}

	// Seal -> KMS wipes barrier key and middleware returns 503
	kmsSvc.Seal()
	rec = httptest.NewRecorder()
	guarded.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when sealed, got %d", rec.Code)
	}
	if _, err := kmsSvc.Decrypt(key.ID, ct, nil); err == nil {
		t.Fatalf("expected Decrypt to fail while sealed")
	}

	// Unseal -> KMS restores barrier key and decrypt succeeds
	if err := kmsSvc.Unseal(bk); err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	pt, err := kmsSvc.Decrypt(key.ID, ct, nil)
	if err != nil || string(pt) != "secret-payload" {
		t.Fatalf("Decrypt after unseal failed: pt=%q err=%v", string(pt), err)
	}
}

func TestQuorumEnforcedInKMSService(t *testing.T) {
	bk := kms.DeriveBarrierKey([]byte("test-quorum-material"))
	kmsSvc, err := kms.NewService(kms.NewMemoryStore(), nil, bk)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	kmsSvc.SetQuorumDestroyEnforced(func() bool { return true })

	key, err := kmsSvc.CreateKey(kms.CreateKeyRequest{
		Name:      "quorum-key",
		Algorithm: kms.AlgAES256GCM,
		BackendID: "memory",
		CreatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	// Direct destroy must be blocked with ErrQuorumRequired
	if _, err := kmsSvc.SetKeyState(key.ID, models.KeyStateDestroyed, "admin"); err != kms.ErrQuorumRequired {
		t.Fatalf("expected ErrQuorumRequired on direct destroy, got %v", err)
	}

	// Self-approval must fail
	if _, err := kmsSvc.DestroyKeyWithQuorum(key.ID, "admin", "admin"); err == nil {
		t.Fatalf("expected self-approval to fail")
	}

	// Distinct approver succeeds
	destroyed, err := kmsSvc.DestroyKeyWithQuorum(key.ID, "admin", "secops")
	if err != nil {
		t.Fatalf("DestroyKeyWithQuorum failed: %v", err)
	}
	if destroyed.State != models.KeyStateDestroyed {
		t.Fatalf("expected Destroyed state, got %s", destroyed.State)
	}
}

func TestAdminFeatureFlagsBlockDisabledModules(t *testing.T) {
	fm := NewFeatureManager(nil)
	h := &Handler{Features: fm}

	flags := DefaultFeatureFlags()
	flags.Transform = false
	flags.Sync = false
	if err := fm.Set(flags, "admin"); err != nil {
		t.Fatalf("fm.Set: %v", err)
	}

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })

	for _, mod := range []string{"transform", "sync"} {
		rec := httptest.NewRecorder()
		h.RequireFeature(mod, okHandler).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for disabled module %s, got %d", mod, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	h.RequireFeature("pki", okHandler).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for enabled module pki, got %d", rec.Code)
	}
}

func TestZeroDiskKeyBootAndTinkBarrierSealUnseal(t *testing.T) {
	tinkOps := crypt.NewSealedTinkOps()
	pathKey, err := tinkOps.GeneratePathKey()
	if err != nil {
		t.Fatalf("GeneratePathKey: %v", err)
	}
	// Sealed at boot -> EncryptPathKey must fail with ErrBarrierSealed
	if _, err := tinkOps.EncryptPathKey(pathKey); !errors.Is(err, crypt.ErrBarrierSealed) {
		t.Fatalf("expected ErrBarrierSealed on zero-disk sealed TinkOps, got %v", err)
	}

	// Generate fresh master keyset purely in RAM (never touching disk) and unseal
	mat, err := crypt.GenerateMasterKeysetBytes()
	if err != nil {
		t.Fatalf("GenerateMasterKeysetBytes: %v", err)
	}
	if err := tinkOps.UnsealFromKeyset(mat); err != nil {
		t.Fatalf("UnsealFromKeyset: %v", err)
	}
	encPath, err := tinkOps.EncryptPathKey(pathKey)
	if err != nil {
		t.Fatalf("EncryptPathKey after unseal: %v", err)
	}

	// Seal wipes in-memory master AEAD -> DecryptPathKey fails
	tinkOps.Seal()
	if _, err := tinkOps.DecryptPathKey(encPath); !errors.Is(err, crypt.ErrBarrierSealed) {
		t.Fatalf("expected ErrBarrierSealed after Seal, got %v", err)
	}

	// Re-unseal from Shamir-unwrapped bytes -> DecryptPathKey succeeds
	if err := tinkOps.UnsealFromKeyset(mat); err != nil {
		t.Fatalf("second UnsealFromKeyset: %v", err)
	}
	if _, err := tinkOps.DecryptPathKey(encPath); err != nil {
		t.Fatalf("DecryptPathKey after re-unseal: %v", err)
	}
}

func TestWALFailClosedReturnsErrorWhenClosed(t *testing.T) {
	w, err := wal.Open(t.TempDir(), wal.DeriveKey([]byte("fail-closed-test")))
	if err != nil {
		t.Fatalf("wal.Open: %v", err)
	}
	_ = w.Close()

	h := &Handler{WAL: w}
	h.Config.WAL.FailClosed = true
	if err := h.recordWAL("SECRET_WRITE", "secrets/test", "admin", nil); err == nil {
		t.Fatalf("expected recordWAL to return error when WAL_FAIL_CLOSED=true and WAL is closed")
	}

	h.Config.WAL.FailClosed = false
	if err := h.recordWAL("SECRET_WRITE", "secrets/test", "admin", nil); err != nil {
		t.Fatalf("expected fail-open recordWAL to swallow error when WAL_FAIL_CLOSED=false, got %v", err)
	}
}
