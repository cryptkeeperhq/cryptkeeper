package handlers

import (
	"encoding/base64"
	"net/http"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/cluster"
	"github.com/cryptkeeperhq/cryptkeeper/internal/kms/backends"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

func (h *Handler) ListBackendCatalog(w http.ResponseWriter, r *http.Request) {
	respondWithJSON(w, backends.Catalog())
}

// syncBackendsFromDB ensures every HA pod's in-memory backend registry matches PostgreSQL.
func (h *Handler) syncBackendsFromDB() {
	if h.DB == nil || h.KMS == nil {
		return
	}
	var records []models.KeyBackendRecord
	if err := h.DB.Model(&records).Select(); err != nil {
		return
	}
	dbIDs := make(map[string]bool, len(records))
	for _, rec := range records {
		dbIDs[rec.ID] = true
		cfg, err := h.KMS.DecryptConfig(rec.EncryptedConfig)
		if err != nil {
			continue
		}
		_, _ = h.KMS.Registry().RegisterFromConfig(rec.ID, rec.Name, backends.BackendType(rec.Type), rec.Description, rec.TenantID, cfg)
	}
	for _, info := range h.KMS.Registry().List() {
		if !info.BuiltIn && !dbIDs[info.ID] {
			_ = h.KMS.Registry().Delete(info.ID)
		}
	}
}

func (h *Handler) ListBackends(w http.ResponseWriter, r *http.Request) {
	h.syncBackendsFromDB()
	respondWithJSON(w, h.KMS.Registry().List())
}

func (h *Handler) CreateBackend(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string               `json:"name"`
		Type        backends.BackendType `json:"type"`
		Description string               `json:"description"`
		TenantID    string               `json:"tenant_id"`
		Config      map[string]string    `json:"config"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if body.Name == "" || body.Type == "" {
		http.Error(w, "name and type are required", http.StatusBadRequest)
		return
	}
	if body.TenantID == "" {
		body.TenantID = "default"
	}

	id := uuid.New().String()
	prov, err := h.KMS.Registry().RegisterFromConfig(id, body.Name, body.Type, body.Description, body.TenantID, body.Config)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	encCfg, err := h.KMS.EncryptConfig(body.Config)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	rec := &models.KeyBackendRecord{
		ID:              id,
		Name:            body.Name,
		Type:            string(body.Type),
		Description:     body.Description,
		TenantID:        body.TenantID,
		PublicConfig:    prov.Info().PublicConfig,
		EncryptedConfig: encCfg,
		CreatedAt:       time.Now().UTC(),
	}
	if _, err := h.DB.Model(rec).Insert(); err != nil {
		_ = h.KMS.Registry().Delete(id)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	actor := actorFromRequest(r)
	_ = h.logAction(actor, "kms_create_backend", &id, map[string]interface{}{
		"name":      body.Name,
		"type":      string(body.Type),
		"tenant_id": body.TenantID,
	})
	if h.Cluster != nil {
		_ = h.Cluster.Broadcast(cluster.Event{Type: "backend_reload", Resource: id})
	}

	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, prov.Info())
}

func (h *Handler) UpdateBackend(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var rec models.KeyBackendRecord
	if err := h.DB.Model(&rec).Where("id = ?", id).First(); err != nil {
		http.Error(w, "backend not found", http.StatusNotFound)
		return
	}
	var body struct {
		Name        string            `json:"name"`
		Description string            `json:"description"`
		TenantID    string            `json:"tenant_id"`
		Config      map[string]string `json:"config"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	existingCfg, _ := h.KMS.DecryptConfig(rec.EncryptedConfig)
	if existingCfg == nil {
		existingCfg = make(map[string]string)
	}
	for k, v := range body.Config {
		// Empty secret fields keep the previously saved secret; non-empty values overwrite
		if v != "" {
			existingCfg[k] = v
		}
	}
	if body.Name != "" {
		rec.Name = body.Name
	}
	if body.TenantID != "" {
		rec.TenantID = body.TenantID
	}
	rec.Description = body.Description

	prov, err := h.KMS.Registry().RegisterFromConfig(rec.ID, rec.Name, backends.BackendType(rec.Type), rec.Description, rec.TenantID, existingCfg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	encCfg, err := h.KMS.EncryptConfig(existingCfg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rec.PublicConfig = prov.Info().PublicConfig
	rec.EncryptedConfig = encCfg
	if _, err := h.DB.Model(&rec).WherePK().Update(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	actor := actorFromRequest(r)
	_ = h.logAction(actor, "kms_update_backend", &id, map[string]interface{}{
		"name":      rec.Name,
		"type":      rec.Type,
		"tenant_id": rec.TenantID,
	})
	if h.Cluster != nil {
		_ = h.Cluster.Broadcast(cluster.Event{Type: "backend_reload", Resource: id})
	}
	respondWithJSON(w, prov.Info())
}

func (h *Handler) TestBackend(w http.ResponseWriter, r *http.Request) {
	h.syncBackendsFromDB()
	id := mux.Vars(r)["id"]
	healthy, msg := h.KMS.Registry().TestHealth(r.Context(), id)
	respondWithJSON(w, map[string]interface{}{
		"id":      id,
		"healthy": healthy,
		"message": msg,
	})
}

func (h *Handler) DeleteBackend(w http.ResponseWriter, r *http.Request) {
	h.syncBackendsFromDB()
	id := mux.Vars(r)["id"]
	if err := h.KMS.Registry().Delete(id); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_, _ = h.DB.Model((*models.KeyBackendRecord)(nil)).Where("id = ?", id).Delete()
	if h.Cluster != nil {
		_ = h.Cluster.Broadcast(cluster.Event{Type: "backend_deleted", Resource: id})
	}
	if h.WAL != nil {
		_, _ = h.WAL.Append("BACKEND_DELETE", "backend/"+id, actorFromRequest(r), nil)
	}
	w.WriteHeader(http.StatusNoContent)
}

// ============================================================================
// Multi-Tenant Management
// ============================================================================

func (h *Handler) ListTenants(w http.ResponseWriter, r *http.Request) {
	var tenants []models.Tenant
	if err := h.DB.Model(&tenants).Order("created_at ASC").Select(); err != nil {
		respondWithError(w, err)
		return
	}
	respondWithJSON(w, tenants)
}

func (h *Handler) CreateTenant(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name             string `json:"name"`
		Description      string `json:"description"`
		DefaultBackendID string `json:"default_backend_id"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if body.Name == "" {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}
	if body.DefaultBackendID == "" {
		body.DefaultBackendID = "postgres"
	}
	t := &models.Tenant{
		ID:               uuid.New().String(),
		Name:             body.Name,
		Description:      body.Description,
		DefaultBackendID: body.DefaultBackendID,
		CreatedAt:        time.Now().UTC(),
	}
	if _, err := h.DB.Model(t).Insert(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	actor := actorFromRequest(r)
	_ = h.logAction(actor, "tenant_create", &t.ID, map[string]interface{}{
		"name":               t.Name,
		"default_backend_id": t.DefaultBackendID,
	})
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, t)
}

// ============================================================================
// Cloud EKM / HYOK (Hold Your Own Key) Endpoints
// ============================================================================

func (h *Handler) EKMWrap(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var body struct {
		PlaintextB64   string `json:"plaintext_b64"`
		AdditionalData string `json:"additional_data,omitempty"`
		Justification  string `json:"justification,omitempty"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	pt, err := base64.StdEncoding.DecodeString(body.PlaintextB64)
	if err != nil {
		http.Error(w, "invalid plaintext_b64", http.StatusBadRequest)
		return
	}
	ct, ver, err := h.KMS.Encrypt(id, pt, []byte(body.AdditionalData))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = h.logAction(actorFromRequest(r), "ekm_wrap", &id, map[string]interface{}{
		"version":       ver,
		"justification": body.Justification,
	})
	respondWithJSON(w, map[string]interface{}{
		"wrapped_key": ct,
		"version":     ver,
	})
}

func (h *Handler) EKMUnwrap(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var body struct {
		WrappedKey     string `json:"wrapped_key"`
		AdditionalData string `json:"additional_data,omitempty"`
		Justification  string `json:"justification,omitempty"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	pt, err := h.KMS.Decrypt(id, body.WrappedKey, []byte(body.AdditionalData))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = h.logAction(actorFromRequest(r), "ekm_unwrap", &id, map[string]interface{}{
		"justification": body.Justification,
	})
	respondWithJSON(w, map[string]interface{}{
		"plaintext_b64": base64.StdEncoding.EncodeToString(pt),
	})
}
