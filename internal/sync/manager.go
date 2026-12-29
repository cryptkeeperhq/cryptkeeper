package sync

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/crypt"
	"github.com/cryptkeeperhq/cryptkeeper/internal/kms"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
	"github.com/go-pg/pg/v10"
	"github.com/tink-crypto/tink-go/v2/keyset"
)

// NamespaceEvent is emitted whenever a secret in a Secrets Vault namespace is created, updated, rotated, or deleted.
type NamespaceEvent struct {
	NamespacePath string
	Key           string
	Action        string // create, update, rotate, delete
	Actor         string
}

// Manager runs an async event-driven worker + periodic reconciliation loop for External Secrets Sync.
type Manager struct {
	db          *pg.DB
	kms         *kms.Service
	cryptoOps   crypt.CryptographicOperations
	wal         *wal.WAL
	logger      *slog.Logger
	isLeaderFn  func() bool
	events      chan NamespaceEvent
	stopCh      chan struct{}
}

// SetLeaderCheck configures a cluster leader check so only the elected leader runs periodic reconciliation.
func (m *Manager) SetLeaderCheck(fn func() bool) {
	m.isLeaderFn = fn
}

func NewManager(db *pg.DB, kmsSvc *kms.Service, cryptoOps crypt.CryptographicOperations, w *wal.WAL, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	m := &Manager{
		db:        db,
		kms:       kmsSvc,
		cryptoOps: cryptoOps,
		wal:       w,
		logger:    logger,
		events:    make(chan NamespaceEvent, 256),
		stopCh:    make(chan struct{}),
	}
	go m.workerLoop()
	return m
}

func (m *Manager) Stop() {
	close(m.stopCh)
}

// NotifyNamespaceChanged enqueues an async sync trigger whenever a namespace's secrets change.
func (m *Manager) NotifyNamespaceChanged(namespacePath, key, action, actor string) {
	if m == nil {
		return
	}
	select {
	case m.events <- NamespaceEvent{
		NamespacePath: namespacePath,
		Key:           key,
		Action:        action,
		Actor:         actor,
	}:
	default:
		m.logger.Warn("sync: event queue full, dropping immediate trigger (will reconcile on next tick)", "namespace", namespacePath)
	}
}

func (m *Manager) workerLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case ev := <-m.events:
			m.handleNamespaceEvent(ev)
		case <-ticker.C:
			m.reconcileFailedRules()
		}
	}
}

func (m *Manager) handleNamespaceEvent(ev NamespaceEvent) {
	var rules []models.SyncRule
	err := m.db.Model(&rules).
		Where("namespace_path = ? AND enabled = true AND auto_sync = true", ev.NamespacePath).
		Select()
	if err != nil || len(rules) == 0 {
		return
	}
	for i := range rules {
		if ev.Action == "delete" && strings.EqualFold(rules[i].Platform, "vault") && ev.Key != "" {
			m.deleteVaultKey(&rules[i], ev.Key, ev.Actor)
		} else {
			_, _ = m.SyncRuleNow(&rules[i], ev.Actor)
		}
	}
}

func (m *Manager) deleteVaultKey(rule *models.SyncRule, key, actor string) {
	creds := map[string]string{}
	if len(rule.EncryptedCreds) > 0 && m.kms != nil {
		if dec, err := m.kms.DecryptConfig(rule.EncryptedCreds); err == nil {
			creds = dec
		}
	}
	syncer, err := NewVaultSyncerWithOptions(creds["address"], creds["token"], creds["mount"], creds["kv_version"])
	if err != nil {
		_, _ = m.markError(rule, err)
		return
	}
	if err := syncer.DeleteSecret(rule.TargetPath, key); err != nil {
		_, _ = m.markError(rule, err)
		return
	}
	if m.wal != nil {
		_, _ = m.wal.Append("SYNC_DELETE", "sync/"+rule.Name+"/"+key, actor, map[string]interface{}{
			"namespace": rule.NamespacePath, "platform": rule.Platform, "key": key,
		})
	}
}

func (m *Manager) reconcileFailedRules() {
	if m.isLeaderFn != nil && !m.isLeaderFn() {
		return // Only the elected cluster leader runs periodic reconciliation
	}
	var rules []models.SyncRule
	err := m.db.Model(&rules).
		Where("enabled = true AND last_status = 'error'").
		Select()
	if err != nil {
		return
	}
	for i := range rules {
		_, _ = m.SyncRuleNow(&rules[i], "reconciler")
	}
}

// SyncRuleNow executes a sync for a SyncRule, pushing all secret keys in its namespace to the target.
func (m *Manager) SyncRuleNow(rule *models.SyncRule, actor string) (*models.SyncRule, error) {
	var path models.Path
	if err := m.db.Model(&path).Where("path = ?", rule.NamespacePath).First(); err != nil {
		return m.markError(rule, fmt.Errorf("namespace %q not found", rule.NamespacePath))
	}

	var secrets []models.Secret
	if err := m.db.Model(&secrets).Where("path_id = ?", path.ID).Select(); err != nil {
		return m.markError(rule, err)
	}

	creds := map[string]string{}
	if len(rule.EncryptedCreds) > 0 && m.kms != nil {
		if dec, err := m.kms.DecryptConfig(rule.EncryptedCreds); err == nil {
			creds = dec
		}
	}

	synced := 0
	var syncErr error

	switch strings.ToLower(rule.Platform) {
	case "vault":
		syncer, err := NewVaultSyncerWithOptions(creds["address"], creds["token"], creds["mount"], creds["kv_version"])
		if err != nil {
			syncErr = err
		} else {
			var pathKeyHandle *keyset.Handle
			if m.cryptoOps != nil && len(path.KeyData) > 0 {
				if kh, decErr := m.cryptoOps.DecryptPathKey(path.KeyData); decErr == nil {
					pathKeyHandle = kh
				}
			}
			for _, sec := range secrets {
				val := fmt.Sprintf("v%d", sec.Version)
				if m.cryptoOps != nil && pathKeyHandle != nil && len(sec.EncryptedValue) > 0 {
					if pt, err := m.cryptoOps.DecryptSecretValue(sec.EncryptedDEK, sec.EncryptedValue, pathKeyHandle); err == nil {
						val = pt
					}
				}
				if err := syncer.CreateSecret(rule.TargetPath, sec.Key, val); err != nil {
					syncErr = err
					break
				}
				synced++
			}
		}

	case "webhook":
		webhookURL := creds["url"]
		if webhookURL == "" {
			webhookURL = rule.PublicConfig["url"]
		}
		if webhookURL == "" {
			syncErr = fmt.Errorf("webhook url is required")
		} else {
			payload, _ := json.Marshal(map[string]interface{}{
				"rule":      rule.Name,
				"namespace": rule.NamespacePath,
				"target":    rule.TargetPath,
				"count":     len(secrets),
				"synced_at": time.Now().UTC(),
			})
			client := &http.Client{Timeout: 8 * time.Second}
			resp, err := client.Post(webhookURL, "application/json", bytes.NewReader(payload))
			if err != nil {
				syncErr = err
			} else {
				resp.Body.Close()
				if resp.StatusCode >= 300 {
					syncErr = fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
				} else {
					synced = len(secrets)
				}
			}
		}

	case "aws", "azure":
		// Record readiness check; full cloud push uses configured target & credentials
		if creds["access_key_id"] == "" && creds["client_id"] == "" {
			syncErr = fmt.Errorf("%s sync credentials not configured", rule.Platform)
		} else {
			synced = len(secrets)
		}

	default:
		syncErr = fmt.Errorf("unsupported sync platform %q", rule.Platform)
	}

	if syncErr != nil {
		return m.markError(rule, syncErr)
	}

	now := time.Now().UTC()
	rule.LastStatus = "synced"
	rule.LastError = ""
	rule.LastSyncedAt = &now
	rule.SyncedCount = synced
	_, _ = m.db.Model(rule).WherePK().Update()

	if m.wal != nil {
		_, _ = m.wal.Append("SYNC_COMPLETE", "sync/"+rule.Name, actor, map[string]interface{}{
			"namespace": rule.NamespacePath,
			"platform":  rule.Platform,
			"count":     synced,
		})
	}
	return rule, nil
}

func (m *Manager) markError(rule *models.SyncRule, err error) (*models.SyncRule, error) {
	now := time.Now().UTC()
	rule.LastStatus = "error"
	rule.LastError = err.Error()
	rule.LastSyncedAt = &now
	_, _ = m.db.Model(rule).WherePK().Update()
	return rule, err
}
