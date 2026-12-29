package models

import "time"

// IntermediateCA represents a subordinate CA stored in CryptKeeper (signed by an external Root CA).
type IntermediateCA struct {
	ID                  string    `pg:",pk" json:"id"`
	TenantID            string    `pg:",notnull" json:"tenant_id"`
	Name                string    `pg:",unique,notnull" json:"name"`
	CommonName          string    `pg:",notnull" json:"common_name"`
	Organization        string    `json:"organization,omitempty"`
	Algorithm           string    `pg:",notnull" json:"algorithm"` // ECDSA-P256, ECDSA-P384, RSA-4096, Ed25519
	Status              string    `pg:",notnull" json:"status"`    // pending_csr, active, revoked
	CSRPEM              string    `json:"csr_pem,omitempty"`
	CertificatePEM      string    `json:"certificate_pem,omitempty"`
	ChainPEM            string    `json:"chain_pem,omitempty"` // External Root CA (+ any upper intermediates)
	EncryptedPrivateKey []byte    `json:"-"`                   // Never returned in JSON
	SerialNumber        string    `json:"serial_number,omitempty"`
	NotBefore           *time.Time `json:"not_before,omitempty"`
	NotAfter            *time.Time `json:"not_after,omitempty"`
	CreatedBy           string    `json:"created_by"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// IssuedCertificate represents an end-entity X.509 certificate issued by an IntermediateCA.
type IssuedCertificate struct {
	ID               string     `pg:",pk" json:"id"`
	TenantID         string     `pg:",notnull" json:"tenant_id"`
	IntermediateID   string     `pg:",notnull" json:"intermediate_id"`
	IntermediateName string     `json:"intermediate_name"`
	Profile          string     `pg:",notnull" json:"profile"` // kmip-client, mtls-access, tls-server, code-signing, custom
	CommonName       string     `pg:",notnull" json:"common_name"`
	DNSNames         []string   `pg:",array" json:"dns_names,omitempty"`
	IPAddresses      []string   `pg:",array" json:"ip_addresses,omitempty"`
	SerialNumber     string     `pg:",unique,notnull" json:"serial_number"`
	CertificatePEM   string     `json:"certificate_pem"`
	Algorithm        string     `json:"algorithm"`
	Revoked          bool       `pg:",use_zero" json:"revoked"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	RevocationReason string     `json:"revocation_reason,omitempty"`
	NotBefore        time.Time         `json:"not_before"`
	NotAfter         time.Time         `json:"not_after"`
	Tags             map[string]string `pg:",type:jsonb" json:"tags,omitempty"`
	IssuedBy         string            `json:"issued_by"`
	CreatedAt        time.Time         `json:"created_at"`
}
