package sync

import (
	"fmt"
	"strings"

	"github.com/cryptkeeperhq/cryptkeeper/config"
	"github.com/hashicorp/vault/api"
)

type VaultSyncer struct {
	client    *api.Client
	mount     string
	kvVersion string // "2" (default) or "1"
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

	vaultConfig := api.DefaultConfig()
	vaultConfig.Address = address

	client, err := api.NewClient(vaultConfig)
	if err != nil {
		return nil, err
	}
	client.SetToken(token)

	return &VaultSyncer{
		client:    client,
		mount:     strings.Trim(mount, "/"),
		kvVersion: kvVersion,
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

func (s *VaultSyncer) CreateSecret(path, key, value string) error {
	sub := s.cleanSubPath(path, key)
	if s.kvVersion == "1" {
		_, err := s.client.Logical().Write(fmt.Sprintf("%s/%s", s.mount, sub), map[string]interface{}{
			"value": value,
		})
		return err
	}
	// KV v2: POST /v1/<mount>/data/<subpath> with {"data": {"value": ...}}
	_, err := s.client.Logical().Write(fmt.Sprintf("%s/data/%s", s.mount, sub), map[string]interface{}{
		"data": map[string]interface{}{
			"value": value,
		},
	})
	return err
}

func (s *VaultSyncer) UpdateSecret(path, key, value string) error {
	return s.CreateSecret(path, key, value)
}

func (s *VaultSyncer) DeleteSecret(path, key string) error {
	sub := s.cleanSubPath(path, key)
	if s.kvVersion == "1" {
		_, err := s.client.Logical().Delete(fmt.Sprintf("%s/%s", s.mount, sub))
		return err
	}
	// KV v2 metadata delete removes all versions cleanly
	_, err := s.client.Logical().Delete(fmt.Sprintf("%s/metadata/%s", s.mount, sub))
	return err
}
