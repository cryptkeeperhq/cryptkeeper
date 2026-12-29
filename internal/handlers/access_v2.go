package handlers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

func hashServiceToken(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

func (h *Handler) ListRoles(w http.ResponseWriter, r *http.Request) {
	respondWithJSON(w, models.BuiltInRoles())
}

func (h *Handler) ListRoleBindings(w http.ResponseWriter, r *http.Request) {
	var bindings []models.RoleBinding
	if err := h.DB.Model(&bindings).Order("created_at DESC").Select(); err != nil {
		respondWithError(w, err)
		return
	}
	if bindings == nil {
		bindings = []models.RoleBinding{}
	}
	respondWithJSON(w, bindings)
}

func (h *Handler) CreateRoleBinding(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID         string   `json:"tenant_id"`
		PrincipalType    string   `json:"principal_type"`
		PrincipalID      string   `json:"principal_id"`
		Role             string   `json:"role"`
		ResourceType     string   `json:"resource_type"`
		ResourcePatterns []string `json:"resource_patterns"`
		Actions          []string `json:"actions"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if body.PrincipalID == "" || body.Role == "" {
		http.Error(w, "principal_id and role are required", http.StatusBadRequest)
		return
	}
	if body.TenantID == "" {
		body.TenantID = "default"
	}
	if body.PrincipalType == "" {
		body.PrincipalType = "user"
	}
	if body.ResourceType == "" {
		body.ResourceType = defaultResourceTypeForRole(body.Role)
	}
	patterns := normalizeStringSlice(body.ResourcePatterns)
	if len(patterns) == 0 {
		patterns = []string{"*"}
	}
	actions := normalizeStringSlice(body.Actions)

	b := &models.RoleBinding{
		ID:               uuid.New().String(),
		TenantID:         body.TenantID,
		PrincipalType:    body.PrincipalType,
		PrincipalID:      body.PrincipalID,
		Role:             body.Role,
		ResourceType:     body.ResourceType,
		ResourcePatterns: patterns,
		Actions:          actions,
		CreatedBy:        actorFromRequest(r),
		CreatedAt:        time.Now().UTC(),
	}
	if _, err := h.DB.Model(b).Insert(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.logAction(b.CreatedBy, "rbac_create_binding", &b.ID, map[string]interface{}{
		"principal_type":    b.PrincipalType,
		"principal_id":      b.PrincipalID,
		"role":              b.Role,
		"tenant_id":         b.TenantID,
		"resource_type":     b.ResourceType,
		"resource_patterns": b.ResourcePatterns,
		"actions":           b.Actions,
	})
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, b)
}

func (h *Handler) DeleteRoleBinding(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if _, err := h.DB.Model((*models.RoleBinding)(nil)).Where("id = ?", id).Delete(); err != nil {
		respondWithError(w, err)
		return
	}
	_ = h.logAction(actorFromRequest(r), "rbac_delete_binding", &id, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) ListServiceTokens(w http.ResponseWriter, r *http.Request) {
	var tokens []models.ServiceToken
	if err := h.DB.Model(&tokens).Order("created_at DESC").Select(); err != nil {
		respondWithError(w, err)
		return
	}
	if tokens == nil {
		tokens = []models.ServiceToken{}
	}
	respondWithJSON(w, tokens)
}

func (h *Handler) CreateServiceToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name             string   `json:"name"`
		TenantID         string   `json:"tenant_id"`
		Role             string   `json:"role"`
		ResourceType     string   `json:"resource_type"`
		ResourcePatterns []string `json:"resource_patterns"`
		Actions          []string `json:"actions"`
		TTLDays          int      `json:"ttl_days"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if body.Name == "" {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}
	if body.TenantID == "" {
		body.TenantID = "default"
	}
	if body.Role == "" {
		body.Role = models.RoleKMSOperator
	}
	if body.ResourceType == "" {
		body.ResourceType = defaultResourceTypeForRole(body.Role)
	}
	patterns := normalizeStringSlice(body.ResourcePatterns)
	if len(patterns) == 0 {
		patterns = []string{"*"}
	}
	actions := normalizeStringSlice(body.Actions)

	rawBytes := make([]byte, 24)
	if _, err := rand.Read(rawBytes); err != nil {
		respondWithError(w, err)
		return
	}
	rawToken := "ck_tok_" + hex.EncodeToString(rawBytes)
	var exp *time.Time
	if body.TTLDays > 0 {
		t := time.Now().UTC().AddDate(0, 0, body.TTLDays)
		exp = &t
	}

	tok := &models.ServiceToken{
		ID:               uuid.New().String(),
		Name:             body.Name,
		TenantID:         body.TenantID,
		Role:             body.Role,
		ResourceType:     body.ResourceType,
		ResourcePatterns: patterns,
		Actions:          actions,
		TokenHash:        hashServiceToken(rawToken),
		Prefix:           rawToken[:14] + "…",
		Revoked:          false,
		ExpiresAt:        exp,
		CreatedBy:        actorFromRequest(r),
		CreatedAt:        time.Now().UTC(),
	}
	if _, err := h.DB.Model(tok).Insert(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.logAction(tok.CreatedBy, "rbac_create_token", &tok.ID, map[string]interface{}{
		"name":              tok.Name,
		"role":              tok.Role,
		"tenant_id":         tok.TenantID,
		"resource_type":     tok.ResourceType,
		"resource_patterns": tok.ResourcePatterns,
		"actions":           tok.Actions,
	})
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, map[string]interface{}{
		"token":  tok,
		"secret": rawToken, // Shown once!
	})
}

func (h *Handler) RevokeServiceToken(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if _, err := h.DB.Model((*models.ServiceToken)(nil)).Set("revoked = true").Where("id = ?", id).Update(); err != nil {
		respondWithError(w, err)
		return
	}
	_ = h.logAction(actorFromRequest(r), "rbac_revoke_token", &id, nil)
	w.WriteHeader(http.StatusNoContent)
}
