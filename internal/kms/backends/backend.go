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
	HardwareBacked       bool     `json:"hardware_backed"`
	PostQuantum          bool     `json:"post_quantum"`
	Ephemeral            bool     `json:"ephemeral"`
	SupportsWrap         bool     `json:"supports_wrap"`
	SupportsProvisioning bool     `json:"supports_provisioning"`
	CloudExternal        bool     `json:"cloud_external"`
	Notes                string   `json:"notes"`
	Algorithms           []string `json:"algorithms"`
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

// CloudKeySpec describes a Customer Managed Key (CMK) to provision in an external cloud KMS
// (AWS KMS for S3 SSE-KMS or Azure Key Vault / Managed HSM for Azure Storage CMK).
type CloudKeySpec struct {
	Name         string
	Description  string
	Algorithm    string            // AES-256-GCM (AWS SYMMETRIC_DEFAULT), RSA-2048/RSA-4096, ECDSA-P256/P384
	Mode         string            // "cloud-native" (default) or "cloud-byok"
	KeyPolicy    string            // Optional AWS KMS key policy JSON (overrides backend default_key_policy)
	Tags         map[string]string // Synced directly to cloud provider tags
	Enabled      bool              // true = Active, false = Pre-Active
	BYOKMaterial []byte            // Raw 32-byte key material when Mode == "cloud-byok"
}

// CloudKeyResult carries the provisioned cloud key identifiers returned to CryptKeeper & KMIP callers.
type CloudKeyResult struct {
	ExternalKeyID  string // Cloud key ID or name
	ExternalKeyURI string // AWS ARN (arn:aws:kms:...) or Azure Key Vault URL (https://.../keys/<name>/<ver>)
	ExternalAlias  string // Optional alias (e.g. alias/cryptkeeper/<name>)
	CloudRegion    string // Cloud region or vault host
	VersionID      string // Cloud version identifier
}

// CloudKeyProvisioner is an optional interface implemented by Cloud KMS backends that can
// natively provision and manage full NIST/KMIP lifecycle (Create, Rotate, Enable/Disable,
// BYOK kill-switch, Schedule Deletion) for Customer Managed Keys (CMKs).
type CloudKeyProvisioner interface {
	CreateCloudKey(ctx context.Context, spec CloudKeySpec) (*CloudKeyResult, error)
	RotateCloudKey(ctx context.Context, externalID, keyName, mode string, byokMaterial []byte) (*CloudKeyResult, error)
	SetCloudKeyEnabled(ctx context.Context, externalID, externalURI string, enabled bool) error
	DestroyCloudKey(ctx context.Context, externalID, externalURI, mode string, purgeOnly bool) error
	EncryptWithCloudKey(ctx context.Context, externalID, externalURI string, plaintext, aad []byte) ([]byte, error)
	DecryptWithCloudKey(ctx context.Context, externalID, externalURI string, ciphertext, aad []byte) ([]byte, error)
}
