package models

import "time"

// OIDCGroupMapping maps an external IdP group (Entra ID, Okta, Google, Keycloak)
// to a CryptKeeper Resource-Scoped RBAC role binding.
type OIDCGroupMapping struct {
	Group            string   `json:"group"`
	Role             string   `json:"role"`
	TenantID         string   `json:"tenant_id,omitempty"`
	ResourceType     string   `json:"resource_type,omitempty"`
	ResourcePatterns []string `json:"resource_patterns,omitempty"`
	Actions          []string `json:"actions,omitempty"`
}

// OIDCProvider configures an OpenID Connect / SSO identity provider.
type OIDCProvider struct {
	ID                    string             `pg:",pk" json:"id"`
	Name                  string             `pg:",unique,notnull" json:"name"`
	IssuerURL             string             `pg:",notnull" json:"issuer_url"`
	ClientID              string             `pg:",notnull" json:"client_id"`
	EncryptedClientSecret []byte             `json:"-"`
	RedirectURI           string             `json:"redirect_uri,omitempty"`
	GroupsClaim           string             `json:"groups_claim"` // default "groups"
	DefaultRole           string             `json:"default_role"` // fallback role if no group matches
	GroupMappings         []OIDCGroupMapping `pg:",type:jsonb" json:"group_mappings,omitempty"`
	Enabled               bool               `pg:",use_zero" json:"enabled"`
	CreatedBy             string             `json:"created_by"`
	CreatedAt             time.Time          `json:"created_at"`
}
