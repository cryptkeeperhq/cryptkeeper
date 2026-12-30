package backends

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrBackendNotFound = errors.New("backends: backend not found")
)

var allPQCAndClassical = []string{
	"AES-256-GCM", "ChaCha20-Poly1305", "HMAC-SHA256",
	"Ed25519", "ECDSA-P256", "ECDSA-P384", "RSA-2048", "RSA-4096",
	"ML-KEM-768", "ML-KEM-1024", "X25519-ML-KEM-768", "ML-DSA-65", "ML-DSA-87",
}

// Catalog returns metadata and required config fields for every supported key storage backend type.
func Catalog() []TypeSpec {
	return []TypeSpec{
		{
			Type:        TypePostgres,
			DisplayName: "PostgreSQL (Envelope-Encrypted)",
			Category:    "Local",
			Description: "Durable relational key storage protected by barrier AES-256-GCM + encrypted WAL.",
			Capabilities: Capabilities{
				PostQuantum:  true,
				SupportsWrap: true,
				Notes:        "Default persistent backend",
				Algorithms:   allPQCAndClassical,
			},
		},
		{
			Type:        TypeMemory,
			DisplayName: "In-Memory (Ephemeral RAM)",
			Category:    "Local",
			Description: "Zero-disk RAM-only storage for ephemeral keys, CI pipelines, and ultra-low latency.",
			Capabilities: Capabilities{
				PostQuantum:  true,
				Ephemeral:    true,
				SupportsWrap: true,
				Notes:        "Keys vanish on process restart",
				Algorithms:   allPQCAndClassical,
			},
		},
		{
			Type:        TypeSoftHSM,
			DisplayName: "SoftHSM2 / PKCS#11 HSM",
			Category:    "HSM",
			Description: "Hardware or SoftHSM2 root-of-trust via PKCS#11 (Thales Luna, YubiHSM, CloudHSM, SoftHSM2).",
			Capabilities: Capabilities{
				HardwareBacked: true,
				PostQuantum:    true,
				SupportsWrap:   true,
				Notes:          "HSM wraps KEKs for classical & PQC keys",
				Algorithms:     allPQCAndClassical,
			},
			Fields: []ConfigField{
				{Key: "module_path", Label: "PKCS#11 Library Path", Placeholder: "/opt/homebrew/lib/softhsm/libsofthsm2.so", Required: true},
				{Key: "token_label", Label: "Token Label", Placeholder: "cryptkeeper-token", Required: true},
				{Key: "pin", Label: "User PIN", Placeholder: "••••", Secret: true, Required: true},
				{Key: "key_label", Label: "KEK Label", Placeholder: "master-kek"},
			},
		},
		{
			Type:        TypeAWSKMS,
			DisplayName: "AWS KMS",
			Category:    "Cloud KMS",
			Description: "Provision & manage AWS KMS CMKs (S3 SSE-KMS, BYOK, rotation, deletion) and wrap KEKs via SigV4.",
			Capabilities: Capabilities{
				HardwareBacked:       true,
				PostQuantum:          true,
				SupportsWrap:         true,
				SupportsProvisioning: true,
				CloudExternal:        true,
				Notes:                "Supports native CMK provisioning (returns ARN), BYOK import/kill-switch, and KEK wrapping",
				Algorithms:           allPQCAndClassical,
			},
			Fields: []ConfigField{
				{Key: "region", Label: "AWS Region", Placeholder: "us-east-1", Required: true},
				{Key: "aws_profile", Label: "AWS CLI Profile (Optional, e.g. default)", Placeholder: "default"},
				{Key: "access_key_id", Label: "Access Key ID (Optional if using profile/env)", Placeholder: "AKIA..."},
				{Key: "secret_access_key", Label: "Secret Access Key (Optional if using profile/env)", Placeholder: "••••••••", Secret: true},
				{Key: "session_token", Label: "STS Session Token (Optional)", Placeholder: "IQoJb3JpZ2lu...", Secret: true},
				{Key: "key_id", Label: "Root KEK Key ID / ARN (Optional for CMK mode)", Placeholder: "alias/cryptkeeper-root"},
				{Key: "default_key_policy", Label: "Default CMK Key Policy JSON (Optional)", Placeholder: "{\"Version\":\"2012-10-17\",...}"},
				{Key: "pending_window_days", Label: "Deletion Pending Window (7-30 days)", Placeholder: "7"},
				{Key: "endpoint", Label: "Custom Endpoint (Optional / LocalStack)", Placeholder: "http://localhost:4566"},
			},
		},
		{
			Type:        TypeAzureKMS,
			DisplayName: "Azure Key Vault",
			Category:    "Cloud KMS",
			Description: "Provision & manage Azure Key Vault CMKs (Azure Storage/Blob CMK) and KEK wrapping via REST v7.4.",
			Capabilities: Capabilities{
				HardwareBacked:       true,
				PostQuantum:          true,
				SupportsWrap:         true,
				SupportsProvisioning: true,
				CloudExternal:        true,
				Notes:                "Supports native Key Vault CMK creation/rotation (returns Key URL) and KEK wrapping",
				Algorithms:           allPQCAndClassical,
			},
			Fields: []ConfigField{
				{Key: "vault_url", Label: "Vault URL", Placeholder: "https://my-vault.vault.azure.net", Required: true},
				{Key: "key_name", Label: "Root KEK Key Name (Optional for CMK mode)", Placeholder: "cryptkeeper-kek"},
				{Key: "tenant_id", Label: "Entra Tenant ID", Placeholder: "00000000-0000-0000-0000-000000000000", Required: true},
				{Key: "client_id", Label: "Client ID", Placeholder: "00000000-0000-0000-0000-000000000000", Required: true},
				{Key: "client_secret", Label: "Client Secret", Placeholder: "••••••••", Secret: true, Required: true},
			},
		},
		{
			Type:        TypeAzureHSM,
			DisplayName: "Azure Managed HSM",
			Category:    "HSM",
			Description: "FIPS 140-3 Level 3 single-tenant Azure Managed HSM CMK provisioning & root of trust.",
			Capabilities: Capabilities{
				HardwareBacked:       true,
				PostQuantum:          true,
				SupportsWrap:         true,
				SupportsProvisioning: true,
				CloudExternal:        true,
				Notes:                "Dedicated FIPS 140-3 Level 3 HSM partition with RSA-HSM/EC-HSM CMK provisioning",
				Algorithms:           allPQCAndClassical,
			},
			Fields: []ConfigField{
				{Key: "vault_url", Label: "Managed HSM URL", Placeholder: "https://my-hsm.managedhsm.azure.net", Required: true},
				{Key: "key_name", Label: "Root KEK Name (Optional for CMK mode)", Placeholder: "cryptkeeper-hsm-kek"},
				{Key: "tenant_id", Label: "Entra Tenant ID", Placeholder: "00000000-0000-0000-0000-000000000000", Required: true},
				{Key: "client_id", Label: "Client ID", Placeholder: "00000000-0000-0000-0000-000000000000", Required: true},
				{Key: "client_secret", Label: "Client Secret", Placeholder: "••••••••", Secret: true, Required: true},
			},
		},
		{
			Type:        TypeGCPKMS,
			DisplayName: "Google Cloud KMS",
			Category:    "Cloud KMS",
			Description: "Google Cloud KMS / Cloud HSM integration via Cloud KMS v1 REST API.",
			Capabilities: Capabilities{
				HardwareBacked: true,
				PostQuantum:    true,
				SupportsWrap:   true,
				CloudExternal:  true,
				Notes:          "Protects CryptKeeper KEKs via GCP Cloud KMS / Cloud HSM",
				Algorithms:     allPQCAndClassical,
			},
			Fields: []ConfigField{
				{Key: "key_resource", Label: "CryptoKey Resource Name", Placeholder: "projects/my-proj/locations/global/keyRings/ck/cryptoKeys/root", Required: true},
				{Key: "access_token", Label: "OAuth2 Access Token", Placeholder: "ya29...", Secret: true, Required: true},
				{Key: "endpoint", Label: "Custom Endpoint (Optional)", Placeholder: "https://cloudkms.googleapis.com"},
			},
		},
	}
}

func specForType(t BackendType) (TypeSpec, bool) {
	for _, s := range Catalog() {
		if s.Type == t {
			return s, true
		}
	}
	return TypeSpec{}, false
}

// Registry manages all active key storage & HSM/Cloud KMS providers.
type Registry struct {
	mu         sync.RWMutex
	providers  map[string]Provider
	defaultID  string
	barrierKey []byte
}

// NewRegistry initializes the backend registry with built-in "postgres" (default) and "memory" backends.
func NewRegistry(barrierKey []byte) (*Registry, error) {
	r := &Registry{
		providers:  make(map[string]Provider),
		defaultID:  "postgres",
		barrierKey: barrierKey,
	}

	now := time.Now().UTC()
	pgSpec, _ := specForType(TypePostgres)
	pgProv, err := NewLocalProvider(Info{
		ID:           "postgres",
		Name:         "Default PostgreSQL",
		Type:         TypePostgres,
		Description:  pgSpec.Description,
		TenantID:     "default",
		IsDefault:    true,
		BuiltIn:      true,
		Healthy:      true,
		HealthMsg:    "Connected (envelope-encrypted + WAL)",
		Capabilities: pgSpec.Capabilities,
		CreatedAt:    now,
	}, barrierKey)
	if err != nil {
		return nil, err
	}

	memSpec, _ := specForType(TypeMemory)
	memProv, err := NewLocalProvider(Info{
		ID:           "memory",
		Name:         "Ephemeral In-Memory",
		Type:         TypeMemory,
		Description:  memSpec.Description,
		TenantID:     "default",
		IsDefault:    false,
		BuiltIn:      true,
		Healthy:      true,
		HealthMsg:    "Ready (RAM-only ephemeral storage)",
		Capabilities: memSpec.Capabilities,
		CreatedAt:    now,
	}, barrierKey)
	if err != nil {
		return nil, err
	}

	r.providers["postgres"] = pgProv
	r.providers["memory"] = memProv
	return r, nil
}

// RegisterFromConfig instantiates and registers a backend provider from configuration.
func (r *Registry) RegisterFromConfig(id, name string, typ BackendType, desc, tenantID string, cfg map[string]string) (Provider, error) {
	spec, ok := specForType(typ)
	if !ok {
		return nil, fmt.Errorf("backends: unsupported backend type %q", typ)
	}
	if tenantID == "" {
		tenantID = "default"
	}

	info := Info{
		ID:           id,
		Name:         name,
		Type:         typ,
		Description:  desc,
		TenantID:     tenantID,
		BuiltIn:      false,
		Capabilities: spec.Capabilities,
		CreatedAt:    time.Now().UTC(),
	}

	var prov Provider
	var err error
	switch typ {
	case TypeMemory, TypePostgres:
		r.mu.RLock()
		bk := make([]byte, len(r.barrierKey))
		copy(bk, r.barrierKey)
		r.mu.RUnlock()
		prov, err = NewLocalProvider(info, bk)
	case TypeSoftHSM:
		r.mu.RLock()
		bk := make([]byte, len(r.barrierKey))
		copy(bk, r.barrierKey)
		r.mu.RUnlock()
		prov, err = NewSoftHSMProvider(info, cfg, bk)
	case TypeAWSKMS:
		prov, err = NewAWSKMSProvider(info, cfg)
	case TypeAzureKMS, TypeAzureHSM:
		prov, err = NewAzureProvider(info, cfg)
	case TypeGCPKMS:
		prov, err = NewGCPKMSProvider(info, cfg)
	default:
		return nil, fmt.Errorf("backends: unsupported backend type %q", typ)
	}
	if err != nil {
		return nil, err
	}

	r.mu.Lock()
	r.providers[id] = prov
	r.mu.Unlock()
	return prov, nil
}

func (r *Registry) Get(id string) (Provider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if id == "" {
		id = r.defaultID
	}
	p, ok := r.providers[id]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrBackendNotFound, id)
	}
	return p, nil
}

func (r *Registry) Delete(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.providers[id]
	if !ok {
		return ErrBackendNotFound
	}
	if p.Info().BuiltIn {
		return errors.New("backends: cannot delete built-in backend")
	}
	_ = p.Close()
	delete(r.providers, id)
	return nil
}

func (r *Registry) List() []Info {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Info, 0, len(r.providers))
	for _, p := range r.providers {
		out = append(out, p.Info())
	}
	return out
}

func (r *Registry) TestHealth(ctx context.Context, id string) (bool, string) {
	p, err := r.Get(id)
	if err != nil {
		return false, err.Error()
	}
	if err := p.HealthCheck(ctx); err != nil {
		return false, err.Error()
	}
	return true, "Healthy"
}

type barrierSealable interface {
	Seal()
	UpdateBarrierKey(newKey []byte) error
}

// Seal zeroes the registry's barrier key and seals all local/fallback providers.
func (r *Registry) Seal() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.barrierKey {
		r.barrierKey[i] = 0
	}
	for _, p := range r.providers {
		if s, ok := p.(barrierSealable); ok {
			s.Seal()
		}
	}
}

// UpdateBarrierKey restores the 32-byte barrier key across the registry and all local/fallback providers.
func (r *Registry) UpdateBarrierKey(newKey []byte) error {
	if len(newKey) != 32 {
		return errors.New("backends: barrier key must be 32 bytes")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.barrierKey) != 32 {
		r.barrierKey = make([]byte, 32)
	}
	copy(r.barrierKey, newKey)
	for _, p := range r.providers {
		if s, ok := p.(barrierSealable); ok {
			if err := s.UpdateBarrierKey(newKey); err != nil {
				return err
			}
		}
	}
	return nil
}
