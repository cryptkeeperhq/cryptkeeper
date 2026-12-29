package models

import "time"

// KeyState follows the NIST SP 800-57 / OASIS KMIP key lifecycle states.
type KeyState string

const (
	KeyStatePreActive   KeyState = "Pre-Active"
	KeyStateActive      KeyState = "Active"
	KeyStateDeactivated KeyState = "Deactivated"
	KeyStateCompromised KeyState = "Compromised"
	KeyStateDestroyed   KeyState = "Destroyed"
)

// Tenant isolates keys, secrets, KMIP clients, and storage backends for multi-tenant KMaaS.
type Tenant struct {
	ID               string    `pg:",pk" json:"id"`
	Name             string    `pg:",unique,notnull" json:"name"`
	Description      string    `json:"description,omitempty"`
	DefaultBackendID string    `pg:",notnull" json:"default_backend_id"`
	CreatedAt        time.Time `json:"created_at"`
}

// KeyBackendRecord persists a configured key storage / HSM / Cloud KMS backend.
// Sensitive credentials (API keys, HSM PINs, client secrets) are AES-256-GCM encrypted in EncryptedConfig.
type KeyBackendRecord struct {
	ID              string    `pg:",pk" json:"id"`
	Name            string    `pg:",unique,notnull" json:"name"`
	Type            string    `pg:",notnull" json:"type"` // memory, postgres, softhsm, aws-kms, azure-kms, azure-hsm, gcp-kms
	Description     string    `json:"description,omitempty"`
	TenantID        string    `pg:",notnull" json:"tenant_id"`
	IsDefault       bool      `pg:",use_zero" json:"is_default"`
	PublicConfig    map[string]string `pg:",type:jsonb" json:"public_config,omitempty"`
	EncryptedConfig []byte    `json:"-"`
	CreatedAt       time.Time `json:"created_at"`
}

// ManagedKey represents a logical cryptographic key managed by CryptKeeper KMaaS & KMIP.
type ManagedKey struct {
	ID             string            `pg:",pk" json:"id"`
	TenantID       string            `pg:",notnull" json:"tenant_id"`
	BackendID      string            `pg:",notnull" json:"backend_id"`
	BackendType    string            `pg:",notnull" json:"backend_type"`
	ExternalRef    string            `json:"external_ref,omitempty"`     // AWS ARN / Azure Key Vault URL / GCP resource name
	ExternalKeyID  string            `json:"external_key_id,omitempty"`  // Cloud key ID / Azure key name
	ExternalAlias  string            `json:"external_alias,omitempty"`   // AWS alias/cryptkeeper/<name>
	CloudRegion    string            `json:"cloud_region,omitempty"`     // Cloud region or vault host
	KeyMode        string            `json:"key_mode,omitempty"`         // local, cloud-native, cloud-byok
	Name           string            `pg:",unique,notnull" json:"name"`
	Description    string            `json:"description,omitempty"`
	Algorithm      string            `pg:",notnull" json:"algorithm"`
	KeyType        string            `pg:",notnull" json:"key_type"` // symmetric, asymmetric, kem, mac
	IsPQC          bool              `pg:",use_zero" json:"is_pqc"`
	State          KeyState          `pg:",notnull" json:"state"`
	CurrentVersion int               `pg:",notnull" json:"current_version"`
	Usages         []string          `pg:",array" json:"usages"`
	Origin         string            `pg:",notnull" json:"origin"` // internal, external (BYOK), kmip
	Tags           map[string]string `pg:",type:jsonb" json:"tags,omitempty"`
	CreatedBy            string            `json:"created_by"`
	CreatedAt            time.Time         `json:"created_at"`
	UpdatedAt            time.Time         `json:"updated_at"`
	RotatedAt            *time.Time        `json:"rotated_at,omitempty"`
	RotationIntervalDays int               `pg:",use_zero" json:"rotation_interval_days"`
	NextRotationAt       *time.Time        `json:"next_rotation_at,omitempty"`
	DestroyedAt          *time.Time        `json:"destroyed_at,omitempty"`
}

// KeyVersion stores encrypted key material for a specific version of a ManagedKey.
type KeyVersion struct {
	ID                string    `pg:",pk" json:"id"`
	KeyID             string    `pg:",notnull" json:"key_id"`
	Version           int       `pg:",notnull" json:"version"`
	Algorithm         string    `pg:",notnull" json:"algorithm"`
	EncryptedMaterial  []byte    `json:"-"` // Never serialized in JSON API responses
	PublicKey          []byte    `json:"public_key,omitempty"`
	ExternalVersionURI string    `json:"external_version_uri,omitempty"` // Versioned cloud URI (e.g. Azure Key Vault kid)
	State              KeyState  `pg:",notnull" json:"state"`
	CreatedAt         time.Time `json:"created_at"`
}
