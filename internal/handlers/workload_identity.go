package handlers

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/go-pg/pg/v10"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// WorkloadTrustRule maps an external OIDC workload issuer (Kubernetes ServiceAccount,
// GitHub Actions, GitLab CI, AWS/GCP workload identity) to a scoped CryptKeeper role
// without storing any long-lived static Service Token in the workload.
type WorkloadTrustRule struct {
	tableName        struct{}  `pg:"workload_trust_rules"`
	ID               string    `json:"id" pg:"id,pk"`
	Name             string    `json:"name" pg:"name,unique"`
	Issuer           string    `json:"issuer" pg:"issuer"`
	JWKSURI          string    `json:"jwks_uri,omitempty" pg:"jwks_uri"`
	StaticJWKSJSON   string    `json:"static_jwks_json,omitempty" pg:"static_jwks_json"`
	Audience         string    `json:"audience" pg:"audience"`
	SubjectPattern   string    `json:"subject_pattern" pg:"subject_pattern"`
	TenantID         string    `json:"tenant_id" pg:"tenant_id"`
	Role             string    `json:"role" pg:"role"`
	ResourceType     string    `json:"resource_type,omitempty" pg:"resource_type"`
	ResourcePatterns []string  `json:"resource_patterns,omitempty" pg:"resource_patterns,type:jsonb"`
	Actions          []string  `json:"actions,omitempty" pg:"actions,type:jsonb"`
	TokenTTLMinutes  int       `json:"token_ttl_minutes" pg:"token_ttl_minutes"`
	Enabled          bool      `json:"enabled" pg:"enabled"`
	CreatedBy        string    `json:"created_by" pg:"created_by"`
	CreatedAt        time.Time `json:"created_at" pg:"created_at"`
}

type cachedJWKS struct {
	doc       *jwksDoc
	expiresAt time.Time
}

var (
	workloadJWKSMu    sync.RWMutex
	workloadJWKSCache = make(map[string]cachedJWKS)
)

func initWorkloadTrustTable(db *pg.DB) {
	if db == nil {
		return
	}
	_, _ = db.Exec(`
		CREATE TABLE IF NOT EXISTS workload_trust_rules (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL UNIQUE,
			issuer TEXT NOT NULL,
			jwks_uri TEXT NOT NULL DEFAULT '',
			static_jwks_json TEXT NOT NULL DEFAULT '',
			audience TEXT NOT NULL DEFAULT 'cryptkeeper',
			subject_pattern TEXT NOT NULL,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			role TEXT NOT NULL,
			resource_type TEXT NOT NULL DEFAULT '*',
			resource_patterns JSONB NOT NULL DEFAULT '["*"]'::jsonb,
			actions JSONB NOT NULL DEFAULT '[]'::jsonb,
			token_ttl_minutes INT NOT NULL DEFAULT 15,
			enabled BOOLEAN NOT NULL DEFAULT TRUE,
			created_by TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
	`)
}

func validateHTTPSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("must be a valid https:// URL")
	}
	host := strings.ToLower(u.Hostname())
	// Block cloud instance metadata endpoints (SSRF protection)
	if host == "169.254.169.254" || host == "metadata.google.internal" || host == "169.254.170.2" {
		return errors.New("metadata endpoints are not permitted as OIDC issuers or JWKS URIs")
	}
	return nil
}

func (h *Handler) ListWorkloadRules(w http.ResponseWriter, r *http.Request) {
	var rules []WorkloadTrustRule
	if err := h.DB.Model(&rules).Order("created_at DESC").Select(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if rules == nil {
		rules = []WorkloadTrustRule{}
	}
	respondWithJSON(w, rules)
}

func (h *Handler) CreateWorkloadRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name             string   `json:"name"`
		Issuer           string   `json:"issuer"`
		JWKSURI          string   `json:"jwks_uri"`
		StaticJWKSJSON   string   `json:"static_jwks_json"`
		Audience         string   `json:"audience"`
		SubjectPattern   string   `json:"subject_pattern"`
		TenantID         string   `json:"tenant_id"`
		Role             string   `json:"role"`
		ResourceType     string   `json:"resource_type"`
		ResourcePatterns []string `json:"resource_patterns"`
		Actions          []string `json:"actions"`
		TokenTTLMinutes  int      `json:"token_ttl_minutes"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.Issuer) == "" || strings.TrimSpace(body.SubjectPattern) == "" || strings.TrimSpace(body.Role) == "" {
		http.Error(w, "name, issuer, subject_pattern, and role are required", http.StatusBadRequest)
		return
	}
	issuer := strings.TrimRight(strings.TrimSpace(body.Issuer), "/")
	if err := validateHTTPSURL(issuer); err != nil {
		http.Error(w, "invalid issuer: "+err.Error(), http.StatusBadRequest)
		return
	}
	jwksURI := strings.TrimSpace(body.JWKSURI)
	if jwksURI != "" {
		if err := validateHTTPSURL(jwksURI); err != nil {
			http.Error(w, "invalid jwks_uri: "+err.Error(), http.StatusBadRequest)
			return
		}
	}
	if body.Audience == "" {
		body.Audience = "cryptkeeper"
	}
	if body.TenantID == "" {
		body.TenantID = "default"
	}
	if body.ResourceType == "" {
		body.ResourceType = "*"
	}
	if len(body.ResourcePatterns) == 0 {
		body.ResourcePatterns = []string{"*"}
	}
	if body.TokenTTLMinutes <= 0 {
		body.TokenTTLMinutes = 15
	}
	if body.TokenTTLMinutes > 120 {
		body.TokenTTLMinutes = 120
	}

	rule := &WorkloadTrustRule{
		ID:               uuid.New().String(),
		Name:             strings.TrimSpace(body.Name),
		Issuer:           issuer,
		JWKSURI:          jwksURI,
		StaticJWKSJSON:   strings.TrimSpace(body.StaticJWKSJSON),
		Audience:         strings.TrimSpace(body.Audience),
		SubjectPattern:   strings.TrimSpace(body.SubjectPattern),
		TenantID:         body.TenantID,
		Role:             body.Role,
		ResourceType:     body.ResourceType,
		ResourcePatterns: body.ResourcePatterns,
		Actions:          body.Actions,
		TokenTTLMinutes:  body.TokenTTLMinutes,
		Enabled:          true,
		CreatedBy:        actorFromRequest(r),
		CreatedAt:        time.Now().UTC(),
	}
	if _, err := h.DB.Model(rule).Insert(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = h.recordWAL("WORKLOAD_RULE_CREATE", "workload/"+rule.Name, actorFromRequest(r), map[string]interface{}{
		"issuer": rule.Issuer, "subject_pattern": rule.SubjectPattern, "role": rule.Role,
	})
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, rule)
}

func (h *Handler) DeleteWorkloadRule(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if _, err := h.DB.Model((*WorkloadTrustRule)(nil)).Where("id = ?", id).Delete(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	workloadJWKSMu.Lock()
	delete(workloadJWKSCache, id)
	workloadJWKSMu.Unlock()
	_ = h.recordWAL("WORKLOAD_RULE_DELETE", "workload/"+id, actorFromRequest(r), nil)
	w.WriteHeader(http.StatusNoContent)
}

// WorkloadLogin exchanges a verified external OIDC JWT (Kubernetes Projected ServiceAccount,
// GitHub Actions OIDC, GitLab CI, etc.) for a short-lived scoped CryptKeeper JWT.
// Permissions are evaluated directly against workload_trust_rules (zero role_bindings race,
// instant revocation when a rule is deleted or disabled).
func (h *Handler) WorkloadLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Rule string `json:"rule"`
		JWT  string `json:"jwt"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if strings.TrimSpace(body.Rule) == "" || strings.TrimSpace(body.JWT) == "" {
		http.Error(w, "rule and jwt are required", http.StatusBadRequest)
		return
	}
	var rule WorkloadTrustRule
	if err := h.DB.Model(&rule).Where("(name = ? OR id = ?) AND enabled = true", body.Rule, body.Rule).First(); err != nil {
		http.Error(w, "workload trust rule not found or disabled", http.StatusUnauthorized)
		return
	}

	claims, err := verifyExternalWorkloadJWT(body.JWT, &rule)
	if err != nil {
		http.Error(w, "workload JWT verification failed: "+err.Error(), http.StatusUnauthorized)
		return
	}

	sub, _ := claims["sub"].(string)
	subDigest := sha256.Sum256([]byte(rule.Issuer + "|" + sub))
	principal := fmt.Sprintf("workload:%s:%s", rule.ID, hex.EncodeToString(subDigest[:6]))

	ttl := time.Duration(rule.TokenTTLMinutes) * time.Minute
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	expiresAt := time.Now().UTC().Add(ttl)
	ckClaims := &models.Claims{
		UserID:   principal,
		Username: principal,
		AuthType: "workload",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(time.Now().UTC()),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, ckClaims)
	signed, err := tok.SignedString(h.JWTKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.recordWAL("WORKLOAD_LOGIN", "workload/"+rule.Name, principal, map[string]interface{}{
		"issuer": rule.Issuer, "sub": sub, "ttl_minutes": rule.TokenTTLMinutes,
	})
	respondWithJSON(w, map[string]interface{}{
		"token":      signed,
		"principal":  principal,
		"subject":    sub,
		"role":       rule.Role,
		"expires_at": expiresAt.Format(time.RFC3339),
	})
}

type jwksDoc struct {
	Keys []struct {
		Kty string `json:"kty"`
		Kid string `json:"kid"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

func fetchWorkloadJWKS(rule *WorkloadTrustRule) (*jwksDoc, error) {
	if rule.StaticJWKSJSON != "" {
		var doc jwksDoc
		if err := json.Unmarshal([]byte(rule.StaticJWKSJSON), &doc); err != nil {
			return nil, fmt.Errorf("invalid static_jwks_json: %w", err)
		}
		return &doc, nil
	}

	now := time.Now()
	workloadJWKSMu.RLock()
	if cached, ok := workloadJWKSCache[rule.ID]; ok && now.Before(cached.expiresAt) {
		workloadJWKSMu.RUnlock()
		return cached.doc, nil
	}
	workloadJWKSMu.RUnlock()

	client := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	jwksURL := rule.JWKSURI
	if jwksURL == "" {
		discURL := strings.TrimRight(rule.Issuer, "/") + "/.well-known/openid-configuration"
		if err := validateHTTPSURL(discURL); err != nil {
			return nil, err
		}
		resp, err := client.Get(discURL)
		if err != nil {
			return nil, fmt.Errorf("oidc discovery failed: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("oidc discovery returned HTTP %d", resp.StatusCode)
		}
		var disc struct {
			JWKSURI string `json:"jwks_uri"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&disc); err != nil || disc.JWKSURI == "" {
			return nil, errors.New("oidc discovery missing jwks_uri")
		}
		jwksURL = disc.JWKSURI
	}
	if err := validateHTTPSURL(jwksURL); err != nil {
		return nil, fmt.Errorf("invalid jwks_uri: %w", err)
	}
	resp, err := client.Get(jwksURL)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks endpoint returned HTTP %d", resp.StatusCode)
	}
	var doc jwksDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode jwks failed: %w", err)
	}

	if rule.ID != "" {
		workloadJWKSMu.Lock()
		workloadJWKSCache[rule.ID] = cachedJWKS{doc: &doc, expiresAt: now.Add(5 * time.Minute)}
		workloadJWKSMu.Unlock()
	}
	return &doc, nil
}

func verifyExternalWorkloadJWT(rawJWT string, rule *WorkloadTrustRule) (jwt.MapClaims, error) {
	doc, err := fetchWorkloadJWKS(rule)
	if err != nil {
		return nil, err
	}
	keyMap := make(map[string]crypto.PublicKey, len(doc.Keys))
	var firstKey crypto.PublicKey
	for _, k := range doc.Keys {
		var pub crypto.PublicKey
		switch k.Kty {
		case "RSA":
			nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
			eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 == nil && err2 == nil {
				pub = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
			}
		case "EC":
			var curve elliptic.Curve
			if k.Crv == "P-256" {
				curve = elliptic.P256()
			} else if k.Crv == "P-384" {
				curve = elliptic.P384()
			}
			xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
			yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if curve != nil && err1 == nil && err2 == nil {
				x, y := new(big.Int).SetBytes(xb), new(big.Int).SetBytes(yb)
				if curve.IsOnCurve(x, y) {
					pub = &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
				}
			}
		}
		if pub != nil {
			if k.Kid != "" {
				keyMap[k.Kid] = pub
			}
			if firstKey == nil {
				firstKey = pub
			}
		}
	}

	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(rawJWT, claims, func(t *jwt.Token) (interface{}, error) {
		switch t.Method.(type) {
		case *jwt.SigningMethodRSA, *jwt.SigningMethodECDSA:
		default:
			return nil, fmt.Errorf("unsupported workload JWT alg %v", t.Header["alg"])
		}
		if kid, ok := t.Header["kid"].(string); ok && kid != "" {
			if pub, found := keyMap[kid]; found {
				return pub, nil
			}
			return nil, fmt.Errorf("unknown JWK kid %q", kid)
		}
		if firstKey != nil {
			return firstKey, nil
		}
		return nil, errors.New("no matching JWK found")
	},
		jwt.WithIssuer(rule.Issuer),
		jwt.WithAudience(rule.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(30*time.Second),
	)
	if err != nil || !tok.Valid {
		return nil, fmt.Errorf("invalid workload JWT: %w", err)
	}

	sub, _ := claims["sub"].(string)
	if sub == "" {
		return nil, errors.New("workload JWT missing sub claim")
	}
	if !matchSubjectGlob(rule.SubjectPattern, sub) {
		return nil, fmt.Errorf("subject %q does not match allowed pattern %q", sub, rule.SubjectPattern)
	}
	return claims, nil
}

func matchSubjectGlob(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "*") && !strings.ContainsAny(pattern[:len(pattern)-1], "*?[") {
		return strings.HasPrefix(value, pattern[:len(pattern)-1])
	}
	ok, err := path.Match(pattern, value)
	return err == nil && ok
}
