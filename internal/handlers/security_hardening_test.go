package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cryptkeeperhq/cryptkeeper/internal/kms"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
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
		"/api/register":                    true,
		"/api/auth/user":                   true,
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
