package kms

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
)

// WrapWithBackend wraps arbitrary key material (such as a Shamir master barrier key for Auto-Unseal)
// using the specified registered storage/HSM/Cloud KMS backend.
func (s *Service) WrapWithBackend(backendID string, plaintext []byte) ([]byte, error) {
	prov, err := s.registry.Get(backendID)
	if err != nil {
		return nil, fmt.Errorf("kms: auto-unseal backend %q not found: %w", backendID, err)
	}
	return prov.WrapKEK(context.Background(), plaintext, []byte("cryptkeeper:auto-unseal"))
}

// UnwrapWithBackend unwraps previously wrapped key material using the specified backend.
func (s *Service) UnwrapWithBackend(backendID string, ciphertext []byte) ([]byte, error) {
	prov, err := s.registry.Get(backendID)
	if err != nil {
		return nil, fmt.Errorf("kms: auto-unseal backend %q not found: %w", backendID, err)
	}
	return prov.UnwrapKEK(context.Background(), ciphertext, []byte("cryptkeeper:auto-unseal"))
}

// SetRotationPolicy configures automated periodic key rotation for a ManagedKey.
// Setting intervalDays <= 0 disables automatic rotation.
func (s *Service) SetRotationPolicy(idOrName string, intervalDays int, actor string) (*models.ManagedKey, error) {
	key, err := s.GetKey(idOrName)
	if err != nil {
		return nil, err
	}
	if key.State == models.KeyStateDestroyed {
		return nil, ErrKeyDestroyed
	}
	now := time.Now().UTC()
	key.RotationIntervalDays = intervalDays
	if intervalDays > 0 {
		next := now.AddDate(0, 0, intervalDays)
		key.NextRotationAt = &next
	} else {
		key.RotationIntervalDays = 0
		key.NextRotationAt = nil
	}
	key.UpdatedAt = now

	st := s.store
	if key.BackendID == "memory" && s.memStore != nil {
		st = s.memStore
	}
	if err := st.UpdateKey(key); err != nil {
		return nil, err
	}
	if s.wal != nil {
		_, _ = s.wal.Append("KEY_ROTATION_POLICY", "kms/"+key.Name, actor, map[string]interface{}{
			"key_id": key.ID, "interval_days": key.RotationIntervalDays, "next_rotation_at": key.NextRotationAt,
		})
	}
	return key, nil
}

// UpdateKeyTags updates arbitrary enterprise metadata tags on a ManagedKey.
func (s *Service) UpdateKeyTags(idOrName string, tags map[string]string, actor string) (*models.ManagedKey, error) {
	key, err := s.GetKey(idOrName)
	if err != nil {
		return nil, err
	}
	key.Tags = tags
	key.UpdatedAt = time.Now().UTC()
	st := s.store
	if key.BackendID == "memory" && s.memStore != nil {
		st = s.memStore
	}
	if err := st.UpdateKey(key); err != nil {
		return nil, err
	}
	if s.wal != nil {
		_, _ = s.wal.Append("KEY_TAGS_UPDATE", "kms/"+key.Name, actor, map[string]interface{}{
			"key_id": key.ID, "tags": tags,
		})
	}
	return key, nil
}

// RotationAlertManager holds optional webhook configuration for rotation & expiry notifications.
type RotationAlertManager struct {
	mu         sync.RWMutex
	webhookURL string
	client     *http.Client
}

var GlobalAlertManager = &RotationAlertManager{
	client: &http.Client{Timeout: 8 * time.Second},
}

func (a *RotationAlertManager) SetWebhookURL(u string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.webhookURL = u
}

func (a *RotationAlertManager) GetWebhookURL() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.webhookURL
}

func (a *RotationAlertManager) SendAlert(event, message string, details map[string]interface{}) {
	url := a.GetWebhookURL()
	if url == "" {
		return
	}
	payload := map[string]interface{}{
		"text":      fmt.Sprintf("[CryptKeeper] %s: %s", event, message), // Slack-compatible
		"event":     event,
		"message":   message,
		"details":   details,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err == nil && resp != nil {
		resp.Body.Close()
	}
}

// RunScheduledRotations checks all Active keys with a rotation policy whose NextRotationAt <= now,
// rotates them atomically, advances NextRotationAt, and dispatches webhook/Slack alerts.
func (s *Service) RunScheduledRotations() int {
	keys, err := s.ListKeys()
	if err != nil {
		return 0
	}
	now := time.Now().UTC()
	rotatedCount := 0
	for _, k := range keys {
		if k.State != models.KeyStateActive || k.RotationIntervalDays <= 0 || k.NextRotationAt == nil {
			continue
		}
		if now.Before(*k.NextRotationAt) {
			continue
		}
		updated, err := s.RotateKey(k.ID, "scheduler:auto-rotate")
		if err != nil {
			continue
		}
		next := now.AddDate(0, 0, updated.RotationIntervalDays)
		updated.NextRotationAt = &next
		st := s.store
		if updated.BackendID == "memory" && s.memStore != nil {
			st = s.memStore
		}
		_ = st.UpdateKey(updated)
		rotatedCount++
		GlobalAlertManager.SendAlert("KEY_AUTO_ROTATED", fmt.Sprintf("Key %q rotated to v%d", updated.Name, updated.CurrentVersion), map[string]interface{}{
			"key_id": updated.ID, "name": updated.Name, "version": updated.CurrentVersion, "next_rotation_at": next,
		})
	}
	return rotatedCount
}
