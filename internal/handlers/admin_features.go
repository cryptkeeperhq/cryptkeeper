package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/cluster"
	"github.com/go-pg/pg/v10"
)

// FeatureFlags controls which CryptKeeper platform modules and security policies
// are globally enabled. Managed via the Admin Control Plane (/api/admin/features)
// and persisted in PostgreSQL + broadcast across all HA replicas.
type FeatureFlags struct {
	Transform     bool `json:"transform"`
	Sync          bool `json:"sync"`
	PKI           bool `json:"pki"`
	ACME          bool `json:"acme"`
	KMIP          bool `json:"kmip"`
	Webhooks      bool `json:"webhooks"`
	SIEM          bool `json:"siem"`
	QuorumDestroy bool `json:"quorum_destroy"`
}

func DefaultFeatureFlags() FeatureFlags {
	return FeatureFlags{
		Transform:     true,
		Sync:          true,
		PKI:           true,
		ACME:          true,
		KMIP:          true,
		Webhooks:      true,
		SIEM:          true,
		QuorumDestroy: true,
	}
}

type systemSettingRow struct {
	tableName struct{}  `pg:"system_settings"`
	Key       string    `pg:"key,pk"`
	ValueJSON string    `pg:"value_json,notnull"`
	UpdatedBy string    `pg:"updated_by,notnull"`
	UpdatedAt time.Time `pg:"updated_at,notnull"`
}

type FeatureManager struct {
	db    *pg.DB
	mu    sync.RWMutex
	flags FeatureFlags
}

func NewFeatureManager(db *pg.DB) *FeatureManager {
	fm := &FeatureManager{
		db:    db,
		flags: DefaultFeatureFlags(),
	}
	if db != nil {
		_, _ = db.Exec(`
			CREATE TABLE IF NOT EXISTS system_settings (
				key        TEXT PRIMARY KEY,
				value_json TEXT NOT NULL,
				updated_by TEXT NOT NULL DEFAULT 'system',
				updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
			)
		`)
		fm.Reload()
	}
	return fm
}

func (fm *FeatureManager) Reload() {
	if fm == nil || fm.db == nil {
		return
	}
	var row systemSettingRow
	if err := fm.db.Model(&row).Where("key = ?", "features").First(); err != nil {
		return
	}
	f := DefaultFeatureFlags()
	if err := json.Unmarshal([]byte(row.ValueJSON), &f); err == nil {
		fm.mu.Lock()
		fm.flags = f
		fm.mu.Unlock()
	}
}

func (fm *FeatureManager) Get() FeatureFlags {
	if fm == nil {
		return DefaultFeatureFlags()
	}
	fm.mu.RLock()
	defer fm.mu.RUnlock()
	return fm.flags
}

func (fm *FeatureManager) IsEnabled(module string) bool {
	f := fm.Get()
	switch strings.ToLower(strings.TrimSpace(module)) {
	case "transform":
		return f.Transform
	case "sync":
		return f.Sync
	case "pki":
		return f.PKI
	case "acme":
		return f.ACME
	case "kmip":
		return f.KMIP
	case "webhooks":
		return f.Webhooks
	case "siem":
		return f.SIEM
	case "quorum_destroy":
		return f.QuorumDestroy
	default:
		return true
	}
}

func (fm *FeatureManager) Set(flags FeatureFlags, actor string) error {
	if fm == nil {
		return nil
	}
	raw, err := json.Marshal(flags)
	if err != nil {
		return err
	}
	if fm.db != nil {
		row := &systemSettingRow{
			Key:       "features",
			ValueJSON: string(raw),
			UpdatedBy: actor,
			UpdatedAt: time.Now().UTC(),
		}
		_, err = fm.db.Model(row).
			OnConflict("(key) DO UPDATE").
			Set("value_json = EXCLUDED.value_json, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at").
			Insert()
		if err != nil {
			return err
		}
	}
	fm.mu.Lock()
	fm.flags = flags
	fm.mu.Unlock()
	return nil
}

// RequireFeature gates an HTTP route behind a global Admin Control Plane module toggle.
func (h *Handler) RequireFeature(module string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.Features != nil && !h.Features.IsEnabled(module) {
			http.Error(w, fmt.Sprintf("Module %q is disabled by administrator", module), http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) GetAdminFeatures(w http.ResponseWriter, r *http.Request) {
	if h.Features == nil {
		respondWithJSON(w, DefaultFeatureFlags())
		return
	}
	respondWithJSON(w, h.Features.Get())
}

func (h *Handler) UpdateAdminFeatures(w http.ResponseWriter, r *http.Request) {
	var body FeatureFlags
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	actor := actorFromRequest(r)
	if h.Features != nil {
		if err := h.Features.Set(body, actor); err != nil {
			respondWithError(w, err)
			return
		}
	}
	if h.Cluster != nil {
		_ = h.Cluster.Broadcast(cluster.Event{Type: "features_updated", Resource: actor})
	}
	h.recordWAL("ADMIN_FEATURES_UPDATE", "system/features", actor, map[string]interface{}{
		"transform":      body.Transform,
		"sync":           body.Sync,
		"pki":            body.PKI,
		"acme":           body.ACME,
		"kmip":           body.KMIP,
		"webhooks":       body.Webhooks,
		"siem":           body.SIEM,
		"quorum_destroy": body.QuorumDestroy,
	})
	respondWithJSON(w, body)
}
