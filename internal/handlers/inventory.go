package handlers

import (
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/cryptkeeperhq/cryptkeeper/internal/siem"
	"github.com/cryptkeeperhq/cryptkeeper/internal/webhooks"
	"github.com/go-pg/pg/v10"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// ============================================================================
// Enterprise Metadata / Tag Updates (Keys & Certificates)
// ============================================================================

func (h *Handler) UpdateKMSKeyTags(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if !h.checkKMSKeyAccess(w, r, id, AccessLevelUpdate) {
		return
	}
	var body struct {
		Tags map[string]string `json:"tags"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	actor := actorFromRequest(r)
	key, err := h.KMS.UpdateKeyTags(id, body.Tags, actor)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if h.Webhooks != nil {
		h.Webhooks.Dispatch("key.tags_updated", "kms/"+key.Name, actor, key.Tags, map[string]interface{}{
			"key_id": key.ID, "algorithm": key.Algorithm,
		})
	}
	respondWithJSON(w, key)
}

func (h *Handler) UpdatePKICertificateTags(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var body struct {
		Tags map[string]string `json:"tags"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	actor := actorFromRequest(r)
	cert, err := h.PKI.UpdateCertificateTags(id, body.Tags, actor)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if h.Webhooks != nil {
		h.Webhooks.Dispatch("cert.tags_updated", "pki/cert/"+cert.CommonName, actor, cert.Tags, map[string]interface{}{
			"cert_id": cert.ID, "serial": cert.SerialNumber,
		})
	}
	respondWithJSON(w, cert)
}

func (h *Handler) UpdatePathTags(w http.ResponseWriter, r *http.Request) {
	pathID := mux.Vars(r)["pathID"]
	var body struct {
		Tags map[string]string `json:"tags"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	var p models.Path
	if err := h.DB.Model(&p).Where("id = ?", pathID).First(); err != nil {
		http.Error(w, "Namespace not found", http.StatusNotFound)
		return
	}
	actor := actorFromRequest(r)
	if !h.hasResourcePermission(actor, "secret", AccessLevelUpdate, p.Path) {
		http.Error(w, "Access denied by RBAC policy", http.StatusForbidden)
		return
	}
	p.Tags = body.Tags
	p.UpdatedAt = time.Now().UTC()
	if _, err := h.DB.Model(&p).Column("tags", "updated_at").Where("id = ?", p.ID).Update(); err != nil {
		respondWithError(w, err)
		return
	}
	if h.WAL != nil {
		_, _ = h.WAL.Append("PATH_TAGS_UPDATE", "secret"+p.Path, actor, map[string]interface{}{
			"path_id": p.ID, "tags": p.Tags,
		})
	}
	if h.Webhooks != nil {
		h.Webhooks.Dispatch("namespace.tags_updated", "secret"+p.Path, actor, p.Tags, map[string]interface{}{
			"path_id": p.ID, "path": p.Path,
		})
	}
	respondWithJSON(w, p)
}

// ============================================================================
// CMDB Asset Inventory API (/api/inventory/v1/assets) & CycloneDX 1.6 CBOM
// ============================================================================

type CMDBAsset struct {
	AssetID              string            `json:"asset_id"`
	AssetType            string            `json:"asset_type"` // key, certificate, ca, namespace
	Name                 string            `json:"name"`
	Algorithm            string            `json:"algorithm,omitempty"`
	IsPQC                bool              `json:"is_pqc"`
	State                string            `json:"state"`
	Backend              string            `json:"backend,omitempty"`
	ExternalRef          string            `json:"external_ref,omitempty"`
	KeyMode              string            `json:"key_mode,omitempty"`
	Owner                string            `json:"owner,omitempty"`
	Tags                 map[string]string `json:"tags,omitempty"`
	RotationIntervalDays int               `json:"rotation_interval_days,omitempty"`
	CreatedAt            time.Time         `json:"created_at"`
	ExpiresAt            *time.Time        `json:"expires_at,omitempty"`
	DaysUntilExpiry      *int              `json:"days_until_expiry,omitempty"`
}

func (h *Handler) collectCMDBAssets(assetTypeFilter, tagFilter, pqcFilter string) []CMDBAsset {
	var assets []CMDBAsset
	now := time.Now().UTC()

	// 1. KMS Keys
	if assetTypeFilter == "" || assetTypeFilter == "key" {
		if keys, err := h.KMS.ListKeys(); err == nil {
			for _, k := range keys {
				owner := k.CreatedBy
				if o := k.Tags["owner"]; o != "" {
					owner = o
				}
				assets = append(assets, CMDBAsset{
					AssetID:              k.ID,
					AssetType:            "key",
					Name:                 k.Name,
					Algorithm:            k.Algorithm,
					IsPQC:                k.IsPQC,
					State:                string(k.State),
					Backend:              k.BackendID,
					ExternalRef:          k.ExternalRef,
					KeyMode:              k.KeyMode,
					Owner:                owner,
					Tags:                 k.Tags,
					RotationIntervalDays: k.RotationIntervalDays,
					CreatedAt:            k.CreatedAt,
				})
			}
		}
	}

	// 2. Issued Certificates
	if assetTypeFilter == "" || assetTypeFilter == "certificate" {
		if certs, err := h.PKI.ListCertificates(""); err == nil {
			for _, c := range certs {
				st := "Active"
				if c.Revoked {
					st = "Revoked"
				} else if now.After(c.NotAfter) {
					st = "Expired"
				}
				days := int(c.NotAfter.Sub(now).Hours() / 24)
				exp := c.NotAfter
				owner := c.IssuedBy
				if o := c.Tags["owner"]; o != "" {
					owner = o
				}
				assets = append(assets, CMDBAsset{
					AssetID:         c.ID,
					AssetType:       "certificate",
					Name:            c.CommonName,
					Algorithm:       c.Algorithm,
					IsPQC:           strings.Contains(c.Algorithm, "ML-DSA"),
					State:           st,
					Backend:         c.IntermediateName,
					Owner:           owner,
					Tags:            c.Tags,
					CreatedAt:       c.CreatedAt,
					ExpiresAt:       &exp,
					DaysUntilExpiry: &days,
				})
			}
		}
	}

	// 3. Intermediate CAs
	if assetTypeFilter == "" || assetTypeFilter == "ca" {
		if cas, err := h.PKI.ListIntermediates(""); err == nil {
			for _, ca := range cas {
				var days *int
				if ca.NotAfter != nil {
					d := int(ca.NotAfter.Sub(now).Hours() / 24)
					days = &d
				}
				assets = append(assets, CMDBAsset{
					AssetID:         ca.ID,
					AssetType:       "ca",
					Name:            ca.Name,
					Algorithm:       ca.Algorithm,
					IsPQC:           strings.Contains(ca.Algorithm, "ML-DSA"),
					State:           ca.Status,
					Owner:           ca.CreatedBy,
					CreatedAt:       ca.CreatedAt,
					ExpiresAt:       ca.NotAfter,
					DaysUntilExpiry: days,
				})
			}
		}
	}

	// 4. Secret Namespaces
	if assetTypeFilter == "" || assetTypeFilter == "namespace" {
		var paths []models.Path
		if err := h.DB.Model(&paths).Order("path ASC").Select(); err == nil {
			for _, p := range paths {
				assets = append(assets, CMDBAsset{
					AssetID:   p.ID,
					AssetType: "namespace",
					Name:      p.Path,
					Algorithm: "AES-256-GCM",
					State:     "Active",
					Backend:   p.EngineType,
					Owner:     p.Tags["owner"],
					Tags:      p.Tags,
					CreatedAt: p.CreatedAt,
				})
			}
		}
	}

	// Apply tag & pqc filters
	var filtered []CMDBAsset
	var tagK, tagV string
	if tagFilter != "" {
		if parts := strings.SplitN(tagFilter, ":", 2); len(parts) == 2 {
			tagK, tagV = parts[0], parts[1]
		} else if parts := strings.SplitN(tagFilter, "=", 2); len(parts) == 2 {
			tagK, tagV = parts[0], parts[1]
		} else {
			tagK = tagFilter
		}
	}
	for _, a := range assets {
		if pqcFilter == "true" && !a.IsPQC {
			continue
		}
		if pqcFilter == "false" && a.IsPQC {
			continue
		}
		if tagK != "" {
			v, ok := a.Tags[tagK]
			if !ok || (tagV != "" && !strings.EqualFold(v, tagV)) {
				continue
			}
		}
		filtered = append(filtered, a)
	}
	return filtered
}

// GetCMDBInventory returns a standardized enterprise asset inventory (JSON or CSV)
// designed for ServiceNow CMDB, Jira Assets, Backstage, and compliance tooling.
func (h *Handler) GetCMDBInventory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	assets := h.collectCMDBAssets(q.Get("type"), q.Get("tag"), q.Get("pqc"))

	if strings.EqualFold(q.Get("format"), "csv") {
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", `attachment; filename="cryptkeeper-cmdb-inventory.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"asset_id", "asset_type", "name", "algorithm", "is_pqc", "state", "backend", "owner", "rotation_interval_days", "expires_at", "days_until_expiry", "tags"})
		for _, a := range assets {
			exp := ""
			if a.ExpiresAt != nil {
				exp = a.ExpiresAt.Format(time.RFC3339)
			}
			days := ""
			if a.DaysUntilExpiry != nil {
				days = strconv.Itoa(*a.DaysUntilExpiry)
			}
			tagsJSON, _ := json.Marshal(a.Tags)
			_ = cw.Write([]string{
				a.AssetID, a.AssetType, a.Name, a.Algorithm, strconv.FormatBool(a.IsPQC),
				a.State, a.Backend, a.Owner, strconv.Itoa(a.RotationIntervalDays), exp, days, string(tagsJSON),
			})
		}
		cw.Flush()
		return
	}

	total := len(assets)
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	if offset < 0 {
		offset = 0
	}
	if offset > total {
		offset = total
	}
	end := total
	if limit > 0 && offset+limit < end {
		end = offset + limit
	}
	if assets == nil {
		assets = []CMDBAsset{}
	}

	respondWithJSON(w, map[string]interface{}{
		"schema":       "cryptkeeper.cmdb.v1",
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"total":        total,
		"offset":       offset,
		"count":        end - offset,
		"assets":       assets[offset:end],
	})
}

// GetCycloneDXCBOM exports a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)
// for NIST PQC, CNSA 2.0, DORA, and PCI-DSS 4.0 compliance audits.
func (h *Handler) GetCycloneDXCBOM(w http.ResponseWriter, r *http.Request) {
	assets := h.collectCMDBAssets("", "", "")
	components := make([]map[string]interface{}, 0, len(assets))

	for _, a := range assets {
		if a.AssetType != "key" && a.AssetType != "certificate" && a.AssetType != "ca" {
			continue
		}
		props := []map[string]string{
			{"name": "cryptkeeper:state", "value": a.State},
			{"name": "cryptkeeper:pqc", "value": strconv.FormatBool(a.IsPQC)},
		}
		if a.Owner != "" {
			props = append(props, map[string]string{"name": "cryptkeeper:owner", "value": a.Owner})
		}
		for k, v := range a.Tags {
			props = append(props, map[string]string{"name": "tag:" + k, "value": v})
		}

		nistLevel := 0
		if strings.Contains(a.Algorithm, "768") || strings.Contains(a.Algorithm, "65") {
			nistLevel = 3
		} else if strings.Contains(a.Algorithm, "1024") || strings.Contains(a.Algorithm, "87") {
			nistLevel = 5
		}

		cryptoProps := map[string]interface{}{
			"assetType": a.AssetType,
			"algorithmProperties": map[string]interface{}{
				"primitive":              a.Algorithm,
				"nistQuantumSecurityLevel": nistLevel,
			},
		}
		if a.ExpiresAt != nil {
			cryptoProps["certificateProperties"] = map[string]interface{}{
				"notValidAfter": a.ExpiresAt.Format(time.RFC3339),
			}
		}

		components = append(components, map[string]interface{}{
			"type":             "cryptographic-asset",
			"bom-ref":          fmt.Sprintf("%s:%s", a.AssetType, a.AssetID),
			"name":             a.Name,
			"cryptoProperties": cryptoProps,
			"properties":       props,
		})
	}

	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	w.Header().Set("Content-Disposition", `attachment; filename="cryptkeeper-cbom-cyclonedx-1.6.json"`)
	respondWithJSON(w, map[string]interface{}{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + uuid.New().String(),
		"version":      1,
		"metadata": map[string]interface{}{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools": map[string]interface{}{
				"components": []map[string]string{
					{"type": "application", "name": "CryptKeeper", "version": "2.0"},
				},
			},
		},
		"components": components,
	})
}

// ============================================================================
// Signed Event Webhooks (/api/webhooks)
// ============================================================================

func (h *Handler) ListWebhooks(w http.ResponseWriter, r *http.Request) {
	var subs []models.WebhookSubscription
	if err := h.DB.Model(&subs).Order("created_at DESC").Select(); err != nil {
		respondWithError(w, err)
		return
	}
	if subs == nil {
		subs = []models.WebhookSubscription{}
	}
	respondWithJSON(w, map[string]interface{}{
		"subscriptions":    subs,
		"supported_events": webhooks.SupportedEvents,
	})
}

func (h *Handler) CreateWebhook(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name       string            `json:"name"`
		URL        string            `json:"url"`
		Events     []string          `json:"events"`
		SigningKey string            `json:"signing_key"`
		Headers    map[string]string `json:"headers"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if body.Name == "" || body.URL == "" {
		http.Error(w, "name and url are required", http.StatusBadRequest)
		return
	}
	if len(body.Events) == 0 {
		body.Events = []string{"*"}
	}
	if body.SigningKey == "" {
		buf := make([]byte, 24)
		_, _ = rand.Read(buf)
		body.SigningKey = "whsec_" + hex.EncodeToString(buf)
	}
	actor := actorFromRequest(r)
	sub := &models.WebhookSubscription{
		ID:         uuid.New().String(),
		Name:       body.Name,
		URL:        body.URL,
		Events:     body.Events,
		SigningKey: body.SigningKey,
		Headers:    body.Headers,
		Enabled:    true,
		CreatedBy:  actor,
		CreatedAt:  time.Now().UTC(),
	}
	if _, err := h.DB.Model(sub).Insert(); err != nil {
		http.Error(w, "Failed to create webhook: "+err.Error(), http.StatusBadRequest)
		return
	}
	if h.WAL != nil {
		_, _ = h.WAL.Append("WEBHOOK_CREATE", "webhook/"+sub.Name, actor, map[string]interface{}{
			"events": sub.Events, "url": sub.URL,
		})
	}
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, map[string]interface{}{
		"subscription": sub,
		"signing_key":  body.SigningKey, // Returned once on creation for HMAC-SHA256 verification
	})
}

func (h *Handler) DeleteWebhook(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if _, err := h.DB.Model((*models.WebhookSubscription)(nil)).Where("id = ?", id).Delete(); err != nil {
		respondWithError(w, err)
		return
	}
	if h.WAL != nil {
		_, _ = h.WAL.Append("WEBHOOK_DELETE", "webhook/"+id, actorFromRequest(r), nil)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) TestWebhook(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if h.Webhooks == nil {
		http.Error(w, "Webhook dispatcher unavailable", http.StatusServiceUnavailable)
		return
	}
	rec, err := h.Webhooks.SendTest(id, actorFromRequest(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	respondWithJSON(w, rec)
}

func (h *Handler) ListWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	var deliveries []models.WebhookDelivery
	if err := h.DB.Model(&deliveries).Order("created_at DESC").Limit(100).Select(); err != nil {
		respondWithError(w, err)
		return
	}
	if deliveries == nil {
		deliveries = []models.WebhookDelivery{}
	}
	respondWithJSON(w, deliveries)
}

// ============================================================================
// Standardized SIEM Audit Export & Streaming (OCSF 1.1 & CEF)
// ============================================================================

func (h *Handler) ExportWALSIEM(w http.ResponseWriter, r *http.Request) {
	if h.WAL == nil {
		http.Error(w, "WAL is not enabled", http.StatusServiceUnavailable)
		return
	}
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "ocsf"
	}
	entries := h.WAL.Status().Recent

	switch format {
	case "cef":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="cryptkeeper-audit.cef.log"`)
		for _, e := range entries {
			_, _ = fmt.Fprintln(w, siem.ToCEF(e))
		}
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="cryptkeeper-audit.json"`)
		respondWithJSON(w, entries)
	default: // OCSF 1.1 NDJSON
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", `attachment; filename="cryptkeeper-audit.ocsf.ndjson"`)
		enc := json.NewEncoder(w)
		for _, e := range entries {
			_ = enc.Encode(siem.ToOCSF(e))
		}
	}
}

func (h *Handler) GetSIEMConfig(w http.ResponseWriter, r *http.Request) {
	h.ensureClusterSettingsTable()
	var raw string
	if _, err := h.DB.QueryOne(pg.Scan(&raw), `SELECT value FROM cluster_settings WHERE key = 'siem_sink_config'`); err == nil && raw != "" {
		var cfg siem.SinkConfig
		if json.Unmarshal([]byte(raw), &cfg) == nil {
			siem.GlobalStreamer.SetConfig(cfg)
		}
	}
	cfg := siem.GlobalStreamer.GetConfig()
	// Redact auth_header on GET
	if cfg.AuthHeader != "" {
		cfg.AuthHeader = "••••••••"
	}
	respondWithJSON(w, cfg)
}

func (h *Handler) SetSIEMConfig(w http.ResponseWriter, r *http.Request) {
	var body siem.SinkConfig
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if body.AuthHeader == "••••••••" {
		body.AuthHeader = siem.GlobalStreamer.GetConfig().AuthHeader
	}
	h.ensureClusterSettingsTable()
	raw, _ := json.Marshal(body)
	_, _ = h.DB.Exec(`
		INSERT INTO cluster_settings (key, value) VALUES ('siem_sink_config', ?)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
	`, string(raw))
	siem.GlobalStreamer.SetConfig(body)
	if h.WAL != nil {
		_, _ = h.WAL.Append("SIEM_CONFIG_UPDATE", "system/siem", actorFromRequest(r), map[string]interface{}{
			"enabled": body.Enabled, "format": body.Format, "endpoint": body.EndpointURL,
		})
	}
	if body.AuthHeader != "" {
		body.AuthHeader = "••••••••"
	}
	respondWithJSON(w, body)
}
