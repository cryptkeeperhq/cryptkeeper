package models

import "time"

// Transformation defines an opt-in data transformation built on top of a CryptKeeper KMS key.
type Transformation struct {
	ID            string    `pg:",pk" json:"id"`
	TenantID      string    `pg:",notnull" json:"tenant_id"`
	Name          string    `pg:",unique,notnull" json:"name"`
	Type          string    `pg:",notnull" json:"type"` // fpe, masking, tokenization
	KeyID         string    `json:"key_id,omitempty"`   // Underlying KMS key ID (required for fpe & tokenization)
	KeyName       string    `json:"key_name,omitempty"`
	Template      string    `pg:",notnull" json:"template"` // credit-card, ssn, numeric, alphanumeric, email, custom
	Alphabet      string    `json:"alphabet,omitempty"`
	MaskingChar   string    `json:"masking_char,omitempty"` // default "*"
	KeepLast      int       `pg:",use_zero" json:"keep_last"`
	Tweak         string    `json:"tweak,omitempty"` // 7-byte hex tweak for FF3-1
	CreatedBy     string    `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
}

// TokenRecord stores an encrypted reversible token mapping for Tokenization transformations.
type TokenRecord struct {
	ID               string    `pg:",pk" json:"id"`
	TransformationID string    `pg:",notnull" json:"transformation_id"`
	Token            string    `pg:",unique,notnull" json:"token"`
	Ciphertext       string    `pg:",notnull" json:"-"` // KMS-encrypted original plaintext
	CreatedAt        time.Time `json:"created_at"`
}

// SyncRule binds a Secrets Vault namespace to an external secrets target (Vault, AWS SSM, Azure KV)
// and triggers automatically on namespace updates + periodic reconciliation.
type SyncRule struct {
	ID             string            `pg:",pk" json:"id"`
	TenantID       string            `pg:",notnull" json:"tenant_id"`
	Name           string            `pg:",unique,notnull" json:"name"`
	NamespacePath  string            `pg:",notnull" json:"namespace_path"` // e.g. /projects/payments
	Platform       string            `pg:",notnull" json:"platform"`       // vault, aws, azure, webhook
	TargetPath     string            `pg:",notnull" json:"target_path"`    // destination prefix in target
	Enabled        bool              `pg:",use_zero" json:"enabled"`
	AutoSync       bool              `pg:",use_zero" json:"auto_sync"` // trigger on every secret mutation
	PublicConfig   map[string]string `pg:",type:jsonb" json:"public_config,omitempty"`
	EncryptedCreds []byte            `json:"-"`
	LastStatus     string            `json:"last_status"` // idle, syncing, synced, error
	LastError      string            `json:"last_error,omitempty"`
	LastSyncedAt   *time.Time        `json:"last_synced_at,omitempty"`
	SyncedCount    int               `pg:",use_zero" json:"synced_count"`
	CreatedBy      string            `json:"created_by"`
	CreatedAt      time.Time         `json:"created_at"`
}
