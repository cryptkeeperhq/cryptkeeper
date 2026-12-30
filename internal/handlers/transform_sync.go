package handlers

import (
	"net/http"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/cryptkeeperhq/cryptkeeper/internal/transform"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// ============================================================================
// Transform Engine API (FPE, Masking, Tokenization built on KMS Keys)
// ============================================================================

func (h *Handler) ListTransformTemplates(w http.ResponseWriter, r *http.Request) {
	respondWithJSON(w, transform.BuiltInTemplates())
}

func (h *Handler) ListTransformations(w http.ResponseWriter, r *http.Request) {
	list, err := h.Transform.ListTransformations()
	if err != nil {
		respondWithError(w, err)
		return
	}
	respondWithJSON(w, list)
}

func (h *Handler) CreateTransformation(w http.ResponseWriter, r *http.Request) {
	var req transform.CreateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		return
	}
	req.CreatedBy = actorFromRequest(r)
	t, err := h.Transform.CreateTransformation(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, t)
}

func (h *Handler) DeleteTransformation(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if err := h.Transform.DeleteTransformation(id); err != nil {
		respondWithError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) TransformEncode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Transformation string `json:"transformation"`
		Value          string `json:"value"`
		Tweak          string `json:"tweak"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	encoded, err := h.Transform.EncodeWithTweak(body.Transformation, body.Value, body.Tweak)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, map[string]string{
		"encoded_value": encoded,
	})
}

func (h *Handler) TransformDecode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Transformation string `json:"transformation"`
		Value          string `json:"value"`
		Tweak          string `json:"tweak"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	decoded, err := h.Transform.DecodeWithTweak(body.Transformation, body.Value, body.Tweak)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, map[string]string{
		"decoded_value": decoded,
	})
}

func (h *Handler) TransformBatchEncode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Items []transform.BatchItem `json:"items"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"results": h.Transform.BatchEncode(body.Items),
	})
}

func (h *Handler) TransformBatchDecode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Items []transform.BatchItem `json:"items"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"results": h.Transform.BatchDecode(body.Items),
	})
}

func (h *Handler) TransformJSON(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Document   map[string]interface{} `json:"document"`
		FieldRules map[string]string      `json:"field_rules"`
		Tweak      string                 `json:"tweak"`
		Decode     bool                   `json:"decode"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if body.Decode && !h.hasResourcePermission(actorFromRequest(r), "transform", "decode", "*") {
		http.Error(w, "Access denied: transform:decode permission required when decode=true", http.StatusForbidden)
		return
	}
	out, err := h.Transform.TransformJSON(body.Document, body.FieldRules, body.Tweak, body.Decode)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"document": out,
	})
}

func (h *Handler) TransformRedactText(w http.ResponseWriter, r *http.Request) {
	var body struct {
		KeyID      string `json:"key_id"`
		Text       string `json:"text"`
		TTLSeconds int    `json:"ttl_seconds"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	res, err := h.Transform.RedactText(body.KeyID, body.Text, body.TTLSeconds)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, res)
}

func (h *Handler) TransformRehydrateText(w http.ResponseWriter, r *http.Request) {
	var body struct {
		KeyID string `json:"key_id"`
		Text  string `json:"text"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	out, err := h.Transform.RehydrateText(body.KeyID, body.Text)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, map[string]string{
		"rehydrated_text": out,
	})
}

// ============================================================================
// Event-Driven External Secrets Sync API
// ============================================================================

func (h *Handler) ListSyncRules(w http.ResponseWriter, r *http.Request) {
	var rules []models.SyncRule
	if err := h.DB.Model(&rules).Order("created_at DESC").Select(); err != nil {
		respondWithError(w, err)
		return
	}
	if rules == nil {
		rules = []models.SyncRule{}
	}
	respondWithJSON(w, rules)
}

func (h *Handler) CreateSyncRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name          string            `json:"name"`
		NamespacePath string            `json:"namespace_path"`
		Platform      string            `json:"platform"` // vault, aws, azure, webhook
		TargetPath    string            `json:"target_path"`
		AutoSync      bool              `json:"auto_sync"`
		Config        map[string]string `json:"config"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if body.Name == "" || body.NamespacePath == "" || body.Platform == "" {
		http.Error(w, "name, namespace_path, and platform are required", http.StatusBadRequest)
		return
	}
	if body.TargetPath == "" {
		body.TargetPath = body.NamespacePath
	}

	encCreds, err := h.KMS.EncryptConfig(body.Config)
	if err != nil {
		respondWithError(w, err)
		return
	}

	pubCfg := map[string]string{}
	for _, k := range []string{"address", "url", "region", "key_vault_name"} {
		if v := body.Config[k]; v != "" {
			pubCfg[k] = v
		}
	}

	rule := &models.SyncRule{
		ID:             uuid.New().String(),
		TenantID:       "default",
		Name:           body.Name,
		NamespacePath:  body.NamespacePath,
		Platform:       body.Platform,
		TargetPath:     body.TargetPath,
		Enabled:        true,
		AutoSync:       body.AutoSync,
		PublicConfig:   pubCfg,
		EncryptedCreds: encCreds,
		LastStatus:     "idle",
		CreatedBy:      actorFromRequest(r),
		CreatedAt:      time.Now().UTC(),
	}
	if _, err := h.DB.Model(rule).Insert(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.logAction(rule.CreatedBy, "sync_create_rule", &rule.ID, map[string]interface{}{
		"namespace": rule.NamespacePath, "platform": rule.Platform, "auto_sync": rule.AutoSync,
	})
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, rule)
}

func (h *Handler) TriggerSyncRule(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var rule models.SyncRule
	if err := h.DB.Model(&rule).Where("id = ?", id).First(); err != nil {
		http.Error(w, "sync rule not found", http.StatusNotFound)
		return
	}
	updated, err := h.SyncManager.SyncRuleNow(&rule, actorFromRequest(r))
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		respondWithJSON(w, updated)
		return
	}
	respondWithJSON(w, updated)
}

func (h *Handler) DeleteSyncRule(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if _, err := h.DB.Model((*models.SyncRule)(nil)).Where("id = ?", id).Delete(); err != nil {
		respondWithError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
