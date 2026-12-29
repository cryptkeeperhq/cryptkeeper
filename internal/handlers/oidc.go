package handlers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

type oidcPendingState struct {
	ProviderID   string
	CodeVerifier string
	ReturnUI     string
	ExpiresAt    time.Time
}

var (
	oidcStateMu sync.Mutex
	oidcStates  = map[string]oidcPendingState{}
)

type oidcDiscovery struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

func fetchOIDCDiscovery(issuer string) (*oidcDiscovery, error) {
	u := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("oidc discovery returned HTTP %d", resp.StatusCode)
	}
	var disc oidcDiscovery
	if err := json.NewDecoder(resp.Body).Decode(&disc); err != nil {
		return nil, err
	}
	return &disc, nil
}

// ListPublicOIDCProviders returns enabled SSO providers for the Login screen (no secrets).
func (h *Handler) ListPublicOIDCProviders(w http.ResponseWriter, r *http.Request) {
	var providers []models.OIDCProvider
	_ = h.DB.Model(&providers).Where("enabled = true").Order("name ASC").Select()
	type pubItem struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		IssuerURL string `json:"issuer_url"`
	}
	out := make([]pubItem, 0, len(providers))
	for _, p := range providers {
		out = append(out, pubItem{ID: p.ID, Name: p.Name, IssuerURL: p.IssuerURL})
	}
	respondWithJSON(w, out)
}

func (h *Handler) ListOIDCProviders(w http.ResponseWriter, r *http.Request) {
	var providers []models.OIDCProvider
	if err := h.DB.Model(&providers).Order("created_at DESC").Select(); err != nil {
		respondWithError(w, err)
		return
	}
	if providers == nil {
		providers = []models.OIDCProvider{}
	}
	respondWithJSON(w, providers)
}

func (h *Handler) CreateOIDCProvider(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name          string                    `json:"name"`
		IssuerURL     string                    `json:"issuer_url"`
		ClientID      string                    `json:"client_id"`
		ClientSecret  string                    `json:"client_secret"`
		RedirectURI   string                    `json:"redirect_uri"`
		GroupsClaim   string                    `json:"groups_claim"`
		DefaultRole   string                    `json:"default_role"`
		GroupMappings []models.OIDCGroupMapping `json:"group_mappings"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if body.Name == "" || body.IssuerURL == "" || body.ClientID == "" {
		http.Error(w, "name, issuer_url, and client_id are required", http.StatusBadRequest)
		return
	}
	if body.GroupsClaim == "" {
		body.GroupsClaim = "groups"
	}
	if body.DefaultRole == "" {
		body.DefaultRole = models.RoleAuditor
	}

	var encSecret []byte
	if body.ClientSecret != "" {
		var err error
		encSecret, err = h.KMS.EncryptConfig(map[string]string{"client_secret": body.ClientSecret})
		if err != nil {
			respondWithError(w, err)
			return
		}
	}

	p := &models.OIDCProvider{
		ID:                    uuid.New().String(),
		Name:                  body.Name,
		IssuerURL:             strings.TrimRight(body.IssuerURL, "/"),
		ClientID:              body.ClientID,
		EncryptedClientSecret: encSecret,
		RedirectURI:           body.RedirectURI,
		GroupsClaim:           body.GroupsClaim,
		DefaultRole:           body.DefaultRole,
		GroupMappings:         body.GroupMappings,
		Enabled:               true,
		CreatedBy:             actorFromRequest(r),
		CreatedAt:             time.Now().UTC(),
	}
	if _, err := h.DB.Model(p).Insert(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if h.WAL != nil {
		_, _ = h.WAL.Append("OIDC_PROVIDER_CREATE", "oidc/"+p.Name, p.CreatedBy, map[string]interface{}{
			"id": p.ID, "issuer": p.IssuerURL,
		})
	}
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, p)
}

func (h *Handler) DeleteOIDCProvider(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if _, err := h.DB.Model((*models.OIDCProvider)(nil)).Where("id = ?", id).Delete(); err != nil {
		respondWithError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// StartOIDCLogin redirects the browser to the IdP's authorization endpoint with PKCE (S256).
func (h *Handler) StartOIDCLogin(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var p models.OIDCProvider
	if err := h.DB.Model(&p).Where("id = ? AND enabled = true", id).First(); err != nil {
		http.Error(w, "OIDC provider not found", http.StatusNotFound)
		return
	}
	disc, err := fetchOIDCDiscovery(p.IssuerURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	stateBytes := make([]byte, 16)
	verBytes := make([]byte, 32)
	_, _ = rand.Read(stateBytes)
	_, _ = rand.Read(verBytes)
	state := hex.EncodeToString(stateBytes)
	verifier := base64.RawURLEncoding.EncodeToString(verBytes)
	chSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(chSum[:])

	returnUI := r.URL.Query().Get("return_url")
	if returnUI == "" {
		returnUI = "http://localhost:3000"
	}
	oidcStateMu.Lock()
	oidcStates[state] = oidcPendingState{
		ProviderID:   p.ID,
		CodeVerifier: verifier,
		ReturnUI:     returnUI,
		ExpiresAt:    time.Now().UTC().Add(10 * time.Minute),
	}
	oidcStateMu.Unlock()

	redirectURI := p.RedirectURI
	if redirectURI == "" {
		scheme := "https"
		if r.TLS == nil {
			scheme = "http"
		}
		redirectURI = fmt.Sprintf("%s://%s/api/auth/oidc/%s/callback", scheme, r.Host, p.ID)
	}

	authURL, _ := url.Parse(disc.AuthorizationEndpoint)
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", "openid profile email groups")
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()
	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

// OIDCCallback exchanges the authorization code for an ID token, syncs group RBAC bindings, and issues a CryptKeeper JWT.
func (h *Handler) OIDCCallback(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")

	oidcStateMu.Lock()
	pending, ok := oidcStates[state]
	delete(oidcStates, state)
	oidcStateMu.Unlock()
	if !ok || pending.ProviderID != id || time.Now().UTC().After(pending.ExpiresAt) {
		http.Error(w, "Invalid or expired OIDC state", http.StatusBadRequest)
		return
	}

	var p models.OIDCProvider
	if err := h.DB.Model(&p).Where("id = ?", id).First(); err != nil {
		http.Error(w, "OIDC provider not found", http.StatusNotFound)
		return
	}
	disc, err := fetchOIDCDiscovery(p.IssuerURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	redirectURI := p.RedirectURI
	if redirectURI == "" {
		scheme := "https"
		if r.TLS == nil {
			scheme = "http"
		}
		redirectURI = fmt.Sprintf("%s://%s/api/auth/oidc/%s/callback", scheme, r.Host, p.ID)
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("client_id", p.ClientID)
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", pending.CodeVerifier)
	if len(p.EncryptedClientSecret) > 0 {
		if cfg, decErr := h.KMS.DecryptConfig(p.EncryptedClientSecret); decErr == nil && cfg["client_secret"] != "" {
			form.Set("client_secret", cfg["client_secret"])
		}
	}

	resp, err := (&http.Client{Timeout: 10 * time.Second}).PostForm(disc.TokenEndpoint, form)
	if err != nil {
		http.Error(w, "OIDC token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		http.Error(w, fmt.Sprintf("OIDC token endpoint returned %d: %s", resp.StatusCode, string(bodyBytes)), http.StatusBadGateway)
		return
	}

	var tokResp struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(bodyBytes, &tokResp); err != nil || tokResp.IDToken == "" {
		http.Error(w, "OIDC response missing id_token", http.StatusBadGateway)
		return
	}

	ckToken, username, err := h.mintSessionFromOIDCClaims(&p, tokResp.IDToken)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}

	target := fmt.Sprintf("%s/#/overview?sso_token=%s&sso_user=%s", strings.TrimRight(pending.ReturnUI, "/"), url.QueryEscape(ckToken), url.QueryEscape(username))
	http.Redirect(w, r, target, http.StatusFound)
}

// ExchangeOIDCToken allows workloads (GitHub Actions, Kubernetes ServiceAccount JWTs, CLI)
// to exchange an external OIDC JWT directly for a CryptKeeper session token + group-mapped RBAC.
func (h *Handler) ExchangeOIDCToken(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var body struct {
		IDToken string `json:"id_token"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if body.IDToken == "" {
		http.Error(w, "id_token is required", http.StatusBadRequest)
		return
	}
	var p models.OIDCProvider
	if err := h.DB.Model(&p).Where("id = ? AND enabled = true", id).First(); err != nil {
		http.Error(w, "OIDC provider not found", http.StatusNotFound)
		return
	}
	ckToken, username, err := h.mintSessionFromOIDCClaims(&p, body.IDToken)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	respondWithJSON(w, map[string]string{
		"token":    ckToken,
		"username": username,
		"provider": p.Name,
	})
}

// ParseOIDCClaims extracts username and groups from an OIDC JWT payload and resolves matching RBAC mappings.
func ParseOIDCClaims(rawJWT, groupsClaim string) (username string, groups []string, issuer string, err error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) < 2 {
		return "", nil, "", fmt.Errorf("invalid JWT format")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", nil, "", fmt.Errorf("invalid JWT payload encoding: %w", err)
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return "", nil, "", fmt.Errorf("invalid JWT JSON: %w", err)
	}
	if iss, ok := claims["iss"].(string); ok {
		issuer = strings.TrimRight(iss, "/")
	}
	for _, k := range []string{"preferred_username", "email", "sub"} {
		if v, ok := claims[k].(string); ok && v != "" {
			username = v
			break
		}
	}
	if username == "" {
		return "", nil, issuer, fmt.Errorf("OIDC token missing subject/email claim")
	}
	if groupsClaim == "" {
		groupsClaim = "groups"
	}
	if rawGroups, ok := claims[groupsClaim].([]interface{}); ok {
		for _, g := range rawGroups {
			if gs, ok := g.(string); ok && gs != "" {
				groups = append(groups, gs)
			}
		}
	}
	return username, groups, issuer, nil
}

// ResolveOIDCGroupMappings returns all RBAC mappings triggered by the user's IdP groups.
func ResolveOIDCGroupMappings(p *models.OIDCProvider, groups []string) []models.OIDCGroupMapping {
	groupSet := make(map[string]bool, len(groups))
	for _, g := range groups {
		groupSet[g] = true
	}
	var matched []models.OIDCGroupMapping
	for _, m := range p.GroupMappings {
		if groupSet[m.Group] {
			matched = append(matched, m)
		}
	}
	if len(matched) == 0 && p.DefaultRole != "" {
		matched = append(matched, models.OIDCGroupMapping{
			Group:            "default",
			Role:             p.DefaultRole,
			TenantID:         "default",
			ResourceType:     defaultResourceTypeForRole(p.DefaultRole),
			ResourcePatterns: []string{"*"},
		})
	}
	return matched
}

func (h *Handler) mintSessionFromOIDCClaims(p *models.OIDCProvider, rawIDToken string) (string, string, error) {
	username, groups, iss, err := ParseOIDCClaims(rawIDToken, p.GroupsClaim)
	if err != nil {
		return "", "", err
	}
	if iss != "" && p.IssuerURL != "" && !strings.EqualFold(iss, strings.TrimRight(p.IssuerURL, "/")) {
		return "", "", fmt.Errorf("OIDC issuer mismatch: token iss=%q expected=%q", iss, p.IssuerURL)
	}

	// Sync IdP groups -> CryptKeeper Resource-Scoped RoleBindings
	mappings := ResolveOIDCGroupMappings(p, groups)
	_, _ = h.DB.Model((*models.RoleBinding)(nil)).
		Where("principal_id = ? AND created_by = ?", username, "oidc:"+p.Name).
		Delete()
	for _, m := range mappings {
		tid := m.TenantID
		if tid == "" {
			tid = "default"
		}
		rt := m.ResourceType
		if rt == "" {
			rt = defaultResourceTypeForRole(m.Role)
		}
		pats := m.ResourcePatterns
		if len(pats) == 0 {
			pats = []string{"*"}
		}
		_, _ = h.DB.Model(&models.RoleBinding{
			ID:               uuid.New().String(),
			TenantID:         tid,
			PrincipalType:    "user",
			PrincipalID:      username,
			Role:             m.Role,
			ResourceType:     rt,
			ResourcePatterns: pats,
			Actions:          m.Actions,
			CreatedBy:        "oidc:" + p.Name,
			CreatedAt:        time.Now().UTC(),
		}).Insert()
	}

	claims := &models.Claims{
		UserID:   "oidc:" + username,
		Username: username,
		AuthType: "user",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(12 * time.Hour)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(h.JWTKey)
	if err != nil {
		return "", "", err
	}
	if h.WAL != nil {
		_, _ = h.WAL.Append("OIDC_LOGIN", "oidc/"+p.Name+"/"+username, username, map[string]interface{}{
			"groups": groups, "bindings_synced": len(mappings),
		})
	}
	return signed, username, nil
}
