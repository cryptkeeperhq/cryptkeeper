package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/cryptkeeperhq/cryptkeeper/internal/cluster"
	"github.com/cryptkeeperhq/cryptkeeper/internal/kms"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/cryptkeeperhq/cryptkeeper/internal/utils"
	"github.com/go-pg/pg/v10"
	"github.com/gorilla/mux"
)

func actorFromRequest(r *http.Request) string {
	if id, ok := r.Context().Value("identity").(utils.Identity); ok && id != nil {
		return id.GetUsername()
	}
	return "system"
}

func (h *Handler) ListKMSAlgorithms(w http.ResponseWriter, r *http.Request) {
	respondWithJSON(w, kms.SupportedAlgorithms())
}

func (h *Handler) ListKMSKeys(w http.ResponseWriter, r *http.Request) {
	tenantID := r.URL.Query().Get("tenant_id")
	keys, err := h.KMS.ListKeysByTenant(tenantID)
	if err != nil {
		respondWithError(w, err)
		return
	}
	actor := actorFromRequest(r)
	filtered := make([]models.ManagedKey, 0, len(keys))
	for _, k := range keys {
		if h.hasResourcePermissionAny(actor, "kms", AccessLevelList, k.Name, k.ID) {
			filtered = append(filtered, k)
		}
	}
	respondWithJSON(w, filtered)
}

func (h *Handler) CreateKMSKey(w http.ResponseWriter, r *http.Request) {
	var req kms.CreateKeyRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		return
	}
	req.CreatedBy = actorFromRequest(r)
	if !h.hasResourcePermission(req.CreatedBy, "kms", AccessLevelCreate, req.Name) {
		http.Error(w, "Access denied by RBAC policy for KMS key "+req.Name, http.StatusForbidden)
		return
	}
	if err := h.Policies.ValidateKeyCreation(req.Algorithm, req.Tags); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.syncBackendsFromDB()
	key, err := h.KMS.CreateKey(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if h.Webhooks != nil {
		h.Webhooks.Dispatch("key.created", "kms/"+key.Name, req.CreatedBy, key.Tags, map[string]interface{}{
			"key_id": key.ID, "algorithm": key.Algorithm, "is_pqc": key.IsPQC, "backend": key.BackendID,
		})
	}
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, key)
}

func (h *Handler) ImportKMSKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string            `json:"name"`
		Description string            `json:"description"`
		Algorithm   string            `json:"algorithm"`
		MaterialB64 string            `json:"material_b64"`
		PublicB64   string            `json:"public_b64"`
		Tags        map[string]string `json:"tags"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if err := h.Policies.ValidateKeyCreation(body.Algorithm, body.Tags); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rawMat, err := base64.StdEncoding.DecodeString(body.MaterialB64)
	if err != nil {
		http.Error(w, "invalid material_b64: "+err.Error(), http.StatusBadRequest)
		return
	}
	var pubKey []byte
	if body.PublicB64 != "" {
		pubKey, err = base64.StdEncoding.DecodeString(body.PublicB64)
		if err != nil {
			http.Error(w, "invalid public_b64: "+err.Error(), http.StatusBadRequest)
			return
		}
	}

	actor := actorFromRequest(r)
	key, err := h.KMS.ImportKey(kms.CreateKeyRequest{
		Name:        body.Name,
		Description: body.Description,
		Algorithm:   body.Algorithm,
		Origin:      "external",
		Tags:        body.Tags,
		CreatedBy:   actor,
	}, rawMat, pubKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, key)
}

func (h *Handler) checkKMSKeyAccess(w http.ResponseWriter, r *http.Request, idOrName, action string) bool {
	actor := actorFromRequest(r)
	targets := []string{idOrName}
	if k, err := h.KMS.GetKey(idOrName); err == nil && k != nil {
		targets = append(targets, k.Name, k.ID)
	}
	if !h.hasResourcePermissionAny(actor, "kms", action, targets...) {
		http.Error(w, "Access denied by RBAC policy for KMS key "+idOrName, http.StatusForbidden)
		return false
	}
	return true
}

func (h *Handler) GetKMSKey(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if !h.checkKMSKeyAccess(w, r, id, AccessLevelRead) {
		return
	}
	key, err := h.KMS.GetKey(id)
	if err != nil {
		if errors.Is(err, kms.ErrKeyNotFound) {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		respondWithError(w, err)
		return
	}
	versions, _ := h.KMS.ListVersions(key.ID)
	respondWithJSON(w, map[string]interface{}{
		"key":      key,
		"versions": versions,
	})
}

func (h *Handler) GetKMSPublicKey(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if !h.checkKMSKeyAccess(w, r, id, AccessLevelRead) {
		return
	}
	pub, key, err := h.KMS.GetPublicKey(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"key_id":         key.ID,
		"name":           key.Name,
		"algorithm":      key.Algorithm,
		"version":        key.CurrentVersion,
		"public_key_b64": base64.StdEncoding.EncodeToString(pub),
	})
}

func (h *Handler) SetKMSRotationPolicy(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if !h.checkKMSKeyAccess(w, r, id, AccessLevelUpdate) {
		return
	}
	var body struct {
		IntervalDays int `json:"interval_days"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	key, err := h.KMS.SetRotationPolicy(id, body.IntervalDays, actorFromRequest(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, key)
}

func (h *Handler) ensureClusterSettingsTable() {
	_, _ = h.DB.Exec(`CREATE TABLE IF NOT EXISTS cluster_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`)
}

func (h *Handler) GetAlertConfig(w http.ResponseWriter, r *http.Request) {
	h.ensureClusterSettingsTable()
	var val string
	if _, err := h.DB.QueryOne(pg.Scan(&val), `SELECT value FROM cluster_settings WHERE key = 'alert_webhook_url'`); err == nil {
		kms.GlobalAlertManager.SetWebhookURL(val)
	}
	respondWithJSON(w, map[string]string{
		"webhook_url": kms.GlobalAlertManager.GetWebhookURL(),
	})
}

func (h *Handler) SetAlertConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		WebhookURL string `json:"webhook_url"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	h.ensureClusterSettingsTable()
	_, _ = h.DB.Exec(`
		INSERT INTO cluster_settings (key, value) VALUES ('alert_webhook_url', ?)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
	`, body.WebhookURL)
	kms.GlobalAlertManager.SetWebhookURL(body.WebhookURL)
	if h.Cluster != nil {
		_ = h.Cluster.Broadcast(cluster.Event{Type: "alert_webhook_updated", Resource: body.WebhookURL})
	}
	if h.WAL != nil {
		_, _ = h.WAL.Append("ALERT_WEBHOOK_UPDATE", "system/alerts", actorFromRequest(r), nil)
	}
	respondWithJSON(w, map[string]string{
		"webhook_url": kms.GlobalAlertManager.GetWebhookURL(),
	})
}

func (h *Handler) RotateKMSKey(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if !h.checkKMSKeyAccess(w, r, id, "rotate") {
		return
	}
	h.syncBackendsFromDB()
	actor := actorFromRequest(r)
	key, err := h.KMS.RotateKey(id, actor)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if h.Webhooks != nil {
		h.Webhooks.Dispatch("key.rotated", "kms/"+key.Name, actor, key.Tags, map[string]interface{}{
			"key_id": key.ID, "version": key.CurrentVersion, "algorithm": key.Algorithm,
		})
	}
	respondWithJSON(w, key)
}

func (h *Handler) UpdateKMSKeyState(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if !h.checkKMSKeyAccess(w, r, id, AccessLevelUpdate) {
		return
	}
	var body struct {
		State models.KeyState `json:"state"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	h.syncBackendsFromDB()
	actor := actorFromRequest(r)
	key, err := h.KMS.SetKeyState(id, body.State, actor)
	if err != nil {
		switch {
		case errors.Is(err, kms.ErrQuorumRequired):
			http.Error(w, err.Error(), http.StatusForbidden)
		case errors.Is(err, kms.ErrSealed):
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
		default:
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
		return
	}
	if h.Webhooks != nil {
		ev := "key.state_changed"
		if key.State == models.KeyStateDestroyed {
			ev = "key.destroyed"
		}
		h.Webhooks.Dispatch(ev, "kms/"+key.Name, actor, key.Tags, map[string]interface{}{
			"key_id": key.ID, "state": string(key.State),
		})
	}
	respondWithJSON(w, key)
}

func (h *Handler) KMSEncrypt(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if !h.checkKMSKeyAccess(w, r, id, "encrypt") {
		return
	}
	var body struct {
		Plaintext string `json:"plaintext"`
		AAD       string `json:"aad,omitempty"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	h.syncBackendsFromDB()
	ct, ver, err := h.KMS.Encrypt(id, []byte(body.Plaintext), []byte(body.AAD))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"ciphertext": ct,
		"version":    ver,
	})
}

func (h *Handler) KMSDecrypt(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if !h.checkKMSKeyAccess(w, r, id, "decrypt") {
		return
	}
	var body struct {
		Ciphertext string `json:"ciphertext"`
		AAD        string `json:"aad,omitempty"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	h.syncBackendsFromDB()
	pt, err := h.KMS.Decrypt(id, body.Ciphertext, []byte(body.AAD))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"plaintext": string(pt),
	})
}

func (h *Handler) KMSEncapsulate(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if !h.checkKMSKeyAccess(w, r, id, "encrypt") {
		return
	}
	ct, ss, ver, err := h.KMS.Encapsulate(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"ciphertext_b64":    base64.StdEncoding.EncodeToString(ct),
		"shared_secret_b64": base64.StdEncoding.EncodeToString(ss),
		"version":           ver,
	})
}

func (h *Handler) KMSDecapsulate(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if !h.checkKMSKeyAccess(w, r, id, "decrypt") {
		return
	}
	var body struct {
		CiphertextB64 string `json:"ciphertext_b64"`
		Version       int    `json:"version,omitempty"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	ct, err := base64.StdEncoding.DecodeString(body.CiphertextB64)
	if err != nil {
		http.Error(w, "invalid ciphertext_b64", http.StatusBadRequest)
		return
	}
	ss, err := h.KMS.Decapsulate(id, ct, body.Version)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"shared_secret_b64": base64.StdEncoding.EncodeToString(ss),
	})
}

func (h *Handler) KMSSign(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if !h.checkKMSKeyAccess(w, r, id, "sign") {
		return
	}
	var body struct {
		Message string `json:"message"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	sig, ver, err := h.KMS.Sign(id, []byte(body.Message))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"signature_b64": base64.StdEncoding.EncodeToString(sig),
		"version":       ver,
	})
}

func (h *Handler) KMSVerify(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if !h.checkKMSKeyAccess(w, r, id, "verify") {
		return
	}
	var body struct {
		Message      string `json:"message"`
		SignatureB64 string `json:"signature_b64"`
		Version      int    `json:"version,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sig, err := base64.StdEncoding.DecodeString(body.SignatureB64)
	if err != nil {
		http.Error(w, "invalid signature_b64", http.StatusBadRequest)
		return
	}
	valid, err := h.KMS.Verify(id, []byte(body.Message), sig, body.Version)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"valid": valid,
	})
}
