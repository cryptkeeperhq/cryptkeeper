package sync

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/config"
)

// VaultSyncer syncs secrets to HashiCorp Vault / OpenBao KV v2 or v1 over standard HTTP
// (zero dependency on the heavy github.com/hashicorp/vault module tree).
type VaultSyncer struct {
	address   string
	token     string
	mount     string
	kvVersion string // "2" (default) or "1"
	client    *http.Client
}

func NewVaultSyncer(cfg *config.Config) (*VaultSyncer, error) {
	return NewVaultSyncerWithOptions(cfg.Sync.Vault.Address, cfg.Sync.Vault.Token, "secret", "2")
}

func NewVaultSyncerWithOptions(address, token, mount, kvVersion string) (*VaultSyncer, error) {
	if strings.TrimSpace(address) == "" {
		return nil, fmt.Errorf("vault: address is required")
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("vault: token is required")
	}
	if mount == "" {
		mount = "secret"
	}
	if kvVersion == "" {
		kvVersion = "2"
	}

	return &VaultSyncer{
		address:   strings.TrimRight(strings.TrimSpace(address), "/"),
		token:     strings.TrimSpace(token),
		mount:     strings.Trim(mount, "/"),
		kvVersion: kvVersion,
		client:    &http.Client{Timeout: 10 * time.Second},
	}, nil
}

func (s *VaultSyncer) cleanSubPath(path, key string) string {
	p := strings.Trim(path, "/")
	k := strings.Trim(key, "/")
	if p == "" {
		return k
	}
	return p + "/" + k
}

func (s *VaultSyncer) doRequest(method, apiPath string, payload interface{}) error {
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, s.address+"/v1/"+strings.TrimLeft(apiPath, "/"), bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", s.token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("vault %s %s failed (%d): %s", method, apiPath, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (s *VaultSyncer) CreateSecret(path, key, value string) error {
	sub := s.cleanSubPath(path, key)
	if s.kvVersion == "1" {
		return s.doRequest(http.MethodPost, fmt.Sprintf("%s/%s", s.mount, sub), map[string]interface{}{
			"value": value,
		})
	}
	return s.doRequest(http.MethodPost, fmt.Sprintf("%s/data/%s", s.mount, sub), map[string]interface{}{
		"data": map[string]interface{}{
			"value": value,
		},
	})
}

func (s *VaultSyncer) UpdateSecret(path, key, value string) error {
	return s.CreateSecret(path, key, value)
}

func (s *VaultSyncer) DeleteSecret(path, key string) error {
	sub := s.cleanSubPath(path, key)
	if s.kvVersion == "1" {
		return s.doRequest(http.MethodDelete, fmt.Sprintf("%s/%s", s.mount, sub), nil)
	}
	return s.doRequest(http.MethodDelete, fmt.Sprintf("%s/metadata/%s", s.mount, sub), nil)
}
