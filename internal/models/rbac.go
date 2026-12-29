package models

import "time"

// Built-in unified RBAC roles across KMS, PKI, KMIP, Backends, Secrets, and WAL/Audit.
const (
	RoleAdmin         = "admin"
	RoleKMSOperator   = "kms-operator"
	RolePKIOperator   = "pki-operator"
	RoleSecretsEditor = "secrets-editor"
	RoleAuditor       = "auditor"
)

// RoleSpec describes a built-in RBAC role and its capabilities.
type RoleSpec struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
}

func BuiltInRoles() []RoleSpec {
	return []RoleSpec{
		{
			ID:          RoleAdmin,
			Name:        "Administrator",
			Description: "Full control across all keys, backends, PKI Sub-CAs, KMIP, secrets, access, and WAL.",
			Permissions: []string{"*"},
		},
		{
			ID:          RoleKMSOperator,
			Name:        "KMS & KMIP Operator",
			Description: "Create, rotate, and use classical & PQC keys via REST, KMIP, and Cloud EKM.",
			Permissions: []string{"kms:*", "kmip:*", "ekm:*"},
		},
		{
			ID:          RolePKIOperator,
			Name:        "PKI Operator",
			Description: "Manage Intermediate CAs, issue/revoke X.509 certificates, and download CRLs.",
			Permissions: []string{"pki:*"},
		},
		{
			ID:          RoleSecretsEditor,
			Name:        "Secrets Editor",
			Description: "Create, read, update, and version KV secret namespaces.",
			Permissions: []string{"secrets:*", "paths:*"},
		},
		{
			ID:          RoleAuditor,
			Name:        "Security Auditor",
			Description: "Read-only inspection of WAL integrity, audit logs, and key/certificate metadata.",
			Permissions: []string{"wal:read", "wal:verify", "audit:read", "kms:list", "pki:list"},
		},
	}
}

// RoleBinding assigns a built-in role to a User, Service Token, or mTLS/KMIP Certificate
// within a Tenant, optionally scoped to specific resource patterns (namespaces, keys, Sub-CAs) and actions.
type RoleBinding struct {
	ID               string    `pg:",pk" json:"id"`
	TenantID         string    `pg:",notnull" json:"tenant_id"`
	PrincipalType    string    `pg:",notnull" json:"principal_type"` // user, service_token, mtls_cert
	PrincipalID      string    `pg:",notnull" json:"principal_id"`   // username, token name/id, or cert CN
	Role             string    `pg:",notnull" json:"role"`
	ResourceType     string    `json:"resource_type,omitempty"`                     // "*", "secret", "kms", "pki", "transform"
	ResourcePatterns []string  `pg:",type:jsonb" json:"resource_patterns,omitempty"` // e.g. ["/projects/foo/*"], ["prod-pqc-*"], ["*"]
	Actions          []string  `pg:",type:jsonb" json:"actions,omitempty"`           // optional action restriction e.g. ["read","list"] or ["encrypt","decrypt"]
	CreatedBy        string    `json:"created_by"`
	CreatedAt        time.Time `json:"created_at"`
}

// ServiceToken is a machine/workload bearer token ("ck_tok_...") hashed with SHA-256 at rest.
type ServiceToken struct {
	ID               string     `pg:",pk" json:"id"`
	Name             string     `pg:",unique,notnull" json:"name"`
	TenantID         string     `pg:",notnull" json:"tenant_id"`
	Role             string     `pg:",notnull" json:"role"`
	ResourceType     string     `json:"resource_type,omitempty"`
	ResourcePatterns []string   `pg:",type:jsonb" json:"resource_patterns,omitempty"`
	Actions          []string   `pg:",type:jsonb" json:"actions,omitempty"`
	TokenHash        string     `pg:",unique,notnull" json:"-"`
	Prefix           string     `pg:",notnull" json:"prefix"` // e.g. "ck_tok_a1b2"
	Revoked          bool       `pg:",use_zero" json:"revoked"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	LastUsedAt       *time.Time `json:"last_used_at,omitempty"`
	CreatedBy        string     `json:"created_by"`
	CreatedAt        time.Time  `json:"created_at"`
}
