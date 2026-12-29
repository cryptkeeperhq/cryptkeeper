package backends

import (
	"context"
	"time"
)

// BackendType identifies a pluggable key storage or external KMS/HSM provider.
type BackendType string

const (
	TypeMemory   BackendType = "memory"
	TypePostgres BackendType = "postgres"
	TypeSoftHSM  BackendType = "softhsm"
	TypeAWSKMS   BackendType = "aws-kms"
	TypeAzureKMS BackendType = "azure-kms"
	TypeAzureHSM BackendType = "azure-hsm"
	TypeGCPKMS   BackendType = "gcp-kms"
)

// Capabilities advertises what a backend supports.
type Capabilities struct {
	HardwareBacked bool     `json:"hardware_backed"`
	PostQuantum    bool     `json:"post_quantum"`
	Ephemeral      bool     `json:"ephemeral"`
	SupportsWrap   bool     `json:"supports_wrap"`
	CloudExternal  bool     `json:"cloud_external"`
	Notes          string   `json:"notes"`
	Algorithms     []string `json:"algorithms"`
}

// Info describes a live registered backend instance.
type Info struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Type         BackendType       `json:"type"`
	Description  string            `json:"description,omitempty"`
	TenantID     string            `json:"tenant_id"`
	IsDefault    bool              `json:"is_default"`
	BuiltIn      bool              `json:"built_in"`
	Healthy      bool              `json:"healthy"`
	HealthMsg    string            `json:"health_msg"`
	PublicConfig map[string]string `json:"public_config,omitempty"`
	Capabilities Capabilities      `json:"capabilities"`
	CreatedAt    time.Time         `json:"created_at"`
}

// ConfigField describes a configuration parameter for the UI catalog.
type ConfigField struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Placeholder string `json:"placeholder"`
	Secret      bool   `json:"secret"`
	Required    bool   `json:"required"`
}

// TypeSpec describes a supported backend type for UI discovery.
type TypeSpec struct {
	Type         BackendType   `json:"type"`
	DisplayName  string        `json:"display_name"`
	Category     string        `json:"category"` // Local, HSM, Cloud KMS
	Description  string        `json:"description"`
	Capabilities Capabilities  `json:"capabilities"`
	Fields       []ConfigField `json:"fields"`
}

// Provider is the unified interface implemented by all key storage, HSM, and Cloud KMS backends.
// Every provider can health-check itself and wrap/unwrap key-encryption-keys (KEKs) so that
// HSMs and Cloud KMSes can serve as the Root of Trust for both classical and Post-Quantum keys.
type Provider interface {
	Info() Info
	HealthCheck(ctx context.Context) error
	WrapKEK(ctx context.Context, plaintext, aad []byte) ([]byte, error)
	UnwrapKEK(ctx context.Context, ciphertext, aad []byte) ([]byte, error)
	Close() error
}
