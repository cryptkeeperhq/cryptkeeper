package models

import "time"

// Transformation defines an opt-in data transformation built on top of a CryptKeeper KMS key.
type Transformation struct {
	ID          string    `pg:",pk" json:"id"`
	TenantID    string    `pg:",notnull" json:"tenant_id"`
	Name        string    `pg:",unique,notnull" json:"name"`
	Type        string    `pg:",notnull" json:"type"` // fpe, blind-index, masking, tokenization
	Algorithm   string    `json:"algorithm,omitempty"` // ff1 (NIST SP 800-38G default), ff3-1 (legacy)
	KeyID       string    `json:"key_id,omitempty"`    // Underlying KMS key ID (required for fpe, blind-index, tokenization)
	KeyName     string    `json:"key_name,omitempty"`
	Template    string    `pg:",notnull" json:"template"` // credit-card, credit-card-bin, ssn, numeric, alphanumeric, email, custom
	Alphabet    string    `json:"alphabet,omitempty"`
	MaskingChar string    `json:"masking_char,omitempty"` // default "*"
	KeepFirst   int       `pg:",use_zero" json:"keep_first"`
	KeepLast    int       `pg:",use_zero" json:"keep_last"`
	Convergent  bool      `pg:",use_zero" json:"convergent"`
	TTLSeconds  int       `pg:",use_zero" json:"ttl_seconds"`
	Tweak       string    `json:"tweak,omitempty"` // default hex tweak for FF1/FF3-1
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
}

// TokenRecord stores an encrypted reversible token mapping for Tokenization and LLM PII Redaction.
type TokenRecord struct {
	ID               string     `pg:",pk" json:"id"`
	TransformationID string     `pg:",notnull" json:"transformation_id"`
	Token            string     `pg:",unique,notnull" json:"token"`
	ValueHash        string     `json:"-"`               // Keyed HMAC-SHA256 for convergent tokenization lookup
	Ciphertext       string     `pg:",notnull" json:"-"` // KMS-encrypted original plaintext
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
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
