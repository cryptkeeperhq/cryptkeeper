package kms

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/kms/backends"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
	"github.com/go-pg/pg/v10"
	"github.com/google/uuid"
)

var (
	ErrKeyNotFound    = errors.New("kms: key not found")
	ErrKeyNotActive   = errors.New("kms: key is not active")
	ErrKeyDestroyed   = errors.New("kms: key has been destroyed")
	ErrSealed         = errors.New("kms: barrier is sealed")
	ErrQuorumRequired = errors.New("kms: dual-control quorum approval required to destroy key")
)

// Store abstracts key metadata & encrypted version persistence.
type Store interface {
	SaveKey(key *models.ManagedKey, ver *models.KeyVersion) error
	UpdateKey(key *models.ManagedKey) error
	AddVersion(key *models.ManagedKey, ver *models.KeyVersion) error
	GetKey(idOrName string) (*models.ManagedKey, error)
	ListKeys() ([]models.ManagedKey, error)
	GetVersion(keyID string, version int) (*models.KeyVersion, error)
	ListVersions(keyID string) ([]models.KeyVersion, error)
	WipeKeyMaterial(keyID string) error
}

// PostgresStore persists keys and encrypted versions in PostgreSQL.
type PostgresStore struct {
	DB *pg.DB
}

func (s *PostgresStore) SaveKey(key *models.ManagedKey, ver *models.KeyVersion) error {
	return s.DB.RunInTransaction(s.DB.Context(), func(tx *pg.Tx) error {
		if _, err := tx.Model(key).Insert(); err != nil {
			return err
		}
		if _, err := tx.Model(ver).Insert(); err != nil {
			return err
		}
		return nil
	})
}

func (s *PostgresStore) UpdateKey(key *models.ManagedKey) error {
	_, err := s.DB.Model(key).WherePK().Update()
	return err
}

func (s *PostgresStore) AddVersion(key *models.ManagedKey, ver *models.KeyVersion) error {
	return s.DB.RunInTransaction(s.DB.Context(), func(tx *pg.Tx) error {
		if _, err := tx.Model(ver).Insert(); err != nil {
			return err
		}
		if _, err := tx.Model(key).WherePK().Update(); err != nil {
			return err
		}
		return nil
	})
}

func (s *PostgresStore) GetKey(idOrName string) (*models.ManagedKey, error) {
	var key models.ManagedKey
	err := s.DB.Model(&key).Where("id = ? OR name = ?", idOrName, idOrName).First()
	if err != nil {
		if errors.Is(err, pg.ErrNoRows) {
			return nil, ErrKeyNotFound
		}
		return nil, err
	}
	return &key, nil
}

func (s *PostgresStore) ListKeys() ([]models.ManagedKey, error) {
	var keys []models.ManagedKey
	err := s.DB.Model(&keys).Order("created_at DESC").Select()
	if err != nil {
		return nil, err
	}
	if keys == nil {
		keys = []models.ManagedKey{}
	}
	return keys, nil
}

func (s *PostgresStore) GetVersion(keyID string, version int) (*models.KeyVersion, error) {
	var ver models.KeyVersion
	err := s.DB.Model(&ver).Where("key_id = ? AND version = ?", keyID, version).First()
	if err != nil {
		if errors.Is(err, pg.ErrNoRows) {
			return nil, ErrKeyNotFound
		}
		return nil, err
	}
	return &ver, nil
}

func (s *PostgresStore) ListVersions(keyID string) ([]models.KeyVersion, error) {
	var versions []models.KeyVersion
	err := s.DB.Model(&versions).Where("key_id = ?", keyID).Order("version DESC").Select()
	if err != nil {
		return nil, err
	}
	return versions, nil
}

func (s *PostgresStore) WipeKeyMaterial(keyID string) error {
	_, err := s.DB.Model((*models.KeyVersion)(nil)).
		Set("encrypted_material = NULL").
		Set("state = ?", models.KeyStateDestroyed).
		Where("key_id = ?", keyID).
		Update()
	return err
}

// MemoryStore is an in-memory Store for unit tests and standalone KMIP testing.
type MemoryStore struct {
	mu       sync.RWMutex
	keys     map[string]*models.ManagedKey
	byName   map[string]string
	versions map[string]map[int]*models.KeyVersion
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		keys:     make(map[string]*models.ManagedKey),
		byName:   make(map[string]string),
		versions: make(map[string]map[int]*models.KeyVersion),
	}
}

func (m *MemoryStore) SaveKey(key *models.ManagedKey, ver *models.KeyVersion) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byName[key.Name]; exists {
		return fmt.Errorf("kms: key name %q already exists", key.Name)
	}
	kc := *key
	vc := *ver
	m.keys[key.ID] = &kc
	m.byName[key.Name] = key.ID
	m.versions[key.ID] = map[int]*models.KeyVersion{ver.Version: &vc}
	return nil
}

func (m *MemoryStore) UpdateKey(key *models.ManagedKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	kc := *key
	m.keys[key.ID] = &kc
	return nil
}

func (m *MemoryStore) AddVersion(key *models.ManagedKey, ver *models.KeyVersion) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	kc := *key
	vc := *ver
	m.keys[key.ID] = &kc
	if m.versions[key.ID] == nil {
		m.versions[key.ID] = make(map[int]*models.KeyVersion)
	}
	m.versions[key.ID][ver.Version] = &vc
	return nil
}

func (m *MemoryStore) GetKey(idOrName string) (*models.ManagedKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if k, ok := m.keys[idOrName]; ok {
		kc := *k
		return &kc, nil
	}
	if id, ok := m.byName[idOrName]; ok {
		kc := *m.keys[id]
		return &kc, nil
	}
	return nil, ErrKeyNotFound
}

func (m *MemoryStore) ListKeys() ([]models.ManagedKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]models.ManagedKey, 0, len(m.keys))
	for _, k := range m.keys {
		out = append(out, *k)
	}
	return out, nil
}

func (m *MemoryStore) GetVersion(keyID string, version int) (*models.KeyVersion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if vm, ok := m.versions[keyID]; ok {
		if v, ok := vm[version]; ok {
			vc := *v
			return &vc, nil
		}
	}
	return nil, ErrKeyNotFound
}

func (m *MemoryStore) ListVersions(keyID string) ([]models.KeyVersion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	vm := m.versions[keyID]
	out := make([]models.KeyVersion, 0, len(vm))
	for _, v := range vm {
		out = append(out, *v)
	}
	return out, nil
}

func (m *MemoryStore) WipeKeyMaterial(keyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, v := range m.versions[keyID] {
		v.EncryptedMaterial = nil
		v.State = models.KeyStateDestroyed
	}
	return nil
}

// Service is the unified KMaaS + Post-Quantum Cryptography engine.
type Service struct {
	store          Store
	memStore       *MemoryStore
	registry       *backends.Registry
	wal            *wal.WAL
	barrierMu      sync.RWMutex
	barrierKey     []byte      // 32-byte AES-256-GCM key protecting stored key material & backend credentials
	sealed         bool        // true when barrier key has been wiped from memory via Seal()
	onBackendMiss  func()      // Optional HA hook to reload backends from PostgreSQL on registry miss
	quorumEnforced func() bool // Optional policy hook requiring dual-control quorum for key destruction
}

// SetQuorumDestroyEnforced registers a policy check that blocks direct key destruction
// (REST, KMIP, CLI) unless approved through dual-control quorum.
func (s *Service) SetQuorumDestroyEnforced(fn func() bool) {
	s.quorumEnforced = fn
}

// IsSealed reports whether the KMS barrier is currently sealed.
func (s *Service) IsSealed() bool {
	s.barrierMu.RLock()
	defer s.barrierMu.RUnlock()
	return s.sealed
}

// Seal zeroes the in-memory barrier key and blocks all cryptographic operations until Unseal().
func (s *Service) Seal() {
	s.barrierMu.Lock()
	for i := range s.barrierKey {
		s.barrierKey[i] = 0
	}
	s.sealed = true
	s.barrierMu.Unlock()
	if s.registry != nil {
		s.registry.Seal()
	}
}

// Unseal restores the 32-byte barrier key in memory and re-enables cryptographic operations.
func (s *Service) Unseal(newBarrierKey []byte) error {
	if len(newBarrierKey) != 32 {
		return fmt.Errorf("kms: barrier key must be 32 bytes, got %d", len(newBarrierKey))
	}
	s.barrierMu.Lock()
	if len(s.barrierKey) != 32 {
		s.barrierKey = make([]byte, 32)
	}
	copy(s.barrierKey, newBarrierKey)
	s.sealed = false
	s.barrierMu.Unlock()
	if s.registry != nil {
		return s.registry.UpdateBarrierKey(newBarrierKey)
	}
	return nil
}

func (s *Service) currentBarrierKey() ([]byte, error) {
	s.barrierMu.RLock()
	defer s.barrierMu.RUnlock()
	if s.sealed || len(s.barrierKey) != 32 {
		return nil, ErrSealed
	}
	cp := make([]byte, 32)
	copy(cp, s.barrierKey)
	return cp, nil
}

// SetBackendSyncHook registers an HA reload callback invoked automatically whenever a
// requested backend ID is not yet present in this pod's in-memory registry (covers HTTP + KMIP).
func (s *Service) SetBackendSyncHook(fn func()) {
	s.onBackendMiss = fn
}

func (s *Service) getProvider(backendID string) (backends.Provider, error) {
	prov, err := s.registry.Get(backendID)
	if err == nil {
		return prov, nil
	}
	if s.onBackendMiss != nil {
		s.onBackendMiss()
		return s.registry.Get(backendID)
	}
	return nil, err
}

// DeriveBarrierKey derives the 32-byte KMS barrier key from master key material.
func DeriveBarrierKey(masterMaterial []byte) []byte {
	h := sha256.New()
	h.Write([]byte("cryptkeeper:kms:barrier:v1:"))
	h.Write(masterMaterial)
	return h.Sum(nil)
}

// NewService creates a new KMaaS Service with a pluggable backend registry.
func NewService(store Store, w *wal.WAL, barrierKey []byte) (*Service, error) {
	if len(barrierKey) != 32 {
		return nil, fmt.Errorf("kms: barrier key must be 32 bytes, got %d", len(barrierKey))
	}
	bk := make([]byte, 32)
	copy(bk, barrierKey)
	reg, err := backends.NewRegistry(bk)
	if err != nil {
		return nil, err
	}
	return &Service{
		store:      store,
		memStore:   NewMemoryStore(),
		registry:   reg,
		wal:        w,
		barrierKey: bk,
	}, nil
}

// Registry returns the pluggable key storage & HSM/Cloud KMS backend registry.
func (s *Service) Registry() *backends.Registry {
	return s.registry
}

// EncryptConfig encrypts sensitive backend config JSON using the barrier key.
func (s *Service) EncryptConfig(cfg map[string]string) ([]byte, error) {
	bk, err := s.currentBarrierKey()
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	return encryptAESGCM(bk, raw, []byte("cryptkeeper:backend-cfg:v1"))
}

// DecryptConfig decrypts sensitive backend config JSON using the barrier key.
func (s *Service) DecryptConfig(enc []byte) (map[string]string, error) {
	bk, err := s.currentBarrierKey()
	if err != nil {
		return nil, err
	}
	raw, err := decryptAESGCM(bk, enc, []byte("cryptkeeper:backend-cfg:v1"))
	if err != nil {
		return nil, err
	}
	var cfg map[string]string
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// CreateKeyRequest defines parameters for creating a new managed key.
type CreateKeyRequest struct {
	Name         string            `json:"name"`
	Description  string            `json:"description,omitempty"`
	Algorithm    string            `json:"algorithm"`
	TenantID     string            `json:"tenant_id,omitempty"`
	BackendID    string            `json:"backend_id,omitempty"`
	KeyMode      string            `json:"key_mode,omitempty"`   // local (default), cloud-native, cloud-byok
	KeyPolicy    string            `json:"key_policy,omitempty"` // Optional AWS KMS key policy JSON
	Usages       []string          `json:"usages,omitempty"`
	Origin       string            `json:"origin,omitempty"`
	Tags         map[string]string `json:"tags,omitempty"`
	InitialState models.KeyState   `json:"initial_state,omitempty"`
	CreatedBy    string            `json:"created_by,omitempty"`
}

func (s *Service) storeForBackend(backendType string) Store {
	if backendType == string(backends.TypeMemory) {
		return s.memStore
	}
	return s.store
}

func (s *Service) findKeyAndStore(idOrName string) (*models.ManagedKey, Store, error) {
	if k, err := s.store.GetKey(idOrName); err == nil {
		return k, s.store, nil
	}
	if k, err := s.memStore.GetKey(idOrName); err == nil {
		return k, s.memStore, nil
	}
	return nil, nil, ErrKeyNotFound
}

func (s *Service) appendWAL(op, resource, actor string, payload map[string]interface{}) error {
	if s.wal == nil {
		return nil
	}
	_, err := s.wal.Append(op, resource, actor, payload)
	return err
}

func (s *Service) wrapMaterial(backendID, keyID string, version int, material []byte) ([]byte, error) {
	bk, err := s.currentBarrierKey()
	if err != nil {
		return nil, err
	}
	aad := []byte(fmt.Sprintf("%s:v%d", keyID, version))
	prov, err := s.getProvider(backendID)
	if err != nil {
		return encryptAESGCM(bk, material, aad)
	}
	return prov.WrapKEK(context.Background(), material, aad)
}

func (s *Service) unwrapMaterial(backendID, keyID string, version int, encrypted []byte) ([]byte, error) {
	bk, err := s.currentBarrierKey()
	if err != nil {
		return nil, err
	}
	if len(encrypted) == 0 {
		return nil, ErrKeyDestroyed
	}
	aad := []byte(fmt.Sprintf("%s:v%d", keyID, version))
	prov, err := s.getProvider(backendID)
	if err != nil {
		return decryptAESGCM(bk, encrypted, aad)
	}
	return prov.UnwrapKEK(context.Background(), encrypted, aad)
}

// CreateKey generates a new classical or PQC managed key, persists it via WAL + assigned Backend.
func (s *Service) CreateKey(req CreateKeyRequest) (*models.ManagedKey, error) {
	if s.IsSealed() {
		return nil, ErrSealed
	}
	info, ok := lookupAlgorithm(req.Algorithm)
	if !ok {
		return nil, fmt.Errorf("kms: unsupported algorithm %q", req.Algorithm)
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = "key-" + uuid.New().String()[:8]
	}
	tenantID := req.TenantID
	if tenantID == "" {
		tenantID = "default"
	}
	backendID := req.BackendID
	if backendID == "" {
		backendID = "postgres"
	}
	prov, err := s.getProvider(backendID)
	if err != nil {
		return nil, err
	}
	backendType := string(prov.Info().Type)

	now := time.Now().UTC()
	keyID := uuid.New().String()
	usages := req.Usages
	if len(usages) == 0 {
		usages = info.DefaultUsages
	}
	origin := req.Origin
	if origin == "" {
		origin = "internal"
	}
	state := req.InitialState
	if state == "" {
		state = models.KeyStateActive
	}

	keyMode := strings.TrimSpace(req.KeyMode)
	// Auto-select cloud-native CMK provisioning when targeting a cloud backend that has no KEK wrapper key configured
	if keyMode == "" {
		if prov.Info().Capabilities.SupportsProvisioning {
			pubCfg := prov.Info().PublicConfig
			if pubCfg["key_id"] == "" && pubCfg["key_name"] == "" {
				keyMode = "cloud-native"
			} else {
				keyMode = "local"
			}
		} else {
			keyMode = "local"
		}
	}

	var (
		encMat        []byte
		pubKey        []byte
		externalRef   string
		externalKeyID string
		externalAlias string
		cloudRegion   string
	)

	if keyMode == "cloud-native" || keyMode == "cloud-byok" {
		provisioner, ok := prov.(backends.CloudKeyProvisioner)
		if !ok {
			return nil, fmt.Errorf("kms: backend %q (%s) does not support cloud CMK provisioning", backendID, backendType)
		}
		var byokMat []byte
		if keyMode == "cloud-byok" {
			byokMat, pubKey, err = generateKeyMaterial(AlgAES256GCM)
			if err != nil {
				return nil, err
			}
			// Keep encrypted backup protected by local barrier key for CryptKeeper custody/re-import
			bk, bkErr := s.currentBarrierKey()
			if bkErr != nil {
				return nil, bkErr
			}
			encMat, err = encryptAESGCM(bk, byokMat, []byte(fmt.Sprintf("%s:v1", keyID)))
			if err != nil {
				return nil, err
			}
		}
		cloudRes, err := provisioner.CreateCloudKey(context.Background(), backends.CloudKeySpec{
			Name:         req.Name,
			Description:  req.Description,
			Algorithm:    info.Name,
			Mode:         keyMode,
			KeyPolicy:    req.KeyPolicy,
			Tags:         req.Tags,
			Enabled:      state == models.KeyStateActive,
			BYOKMaterial: byokMat,
		})
		if err != nil {
			return nil, fmt.Errorf("kms: cloud CMK provisioning failed: %w", err)
		}
		externalRef = cloudRes.ExternalKeyURI
		externalKeyID = cloudRes.ExternalKeyID
		externalAlias = cloudRes.ExternalAlias
		cloudRegion = cloudRes.CloudRegion
	} else {
		var material []byte
		material, pubKey, err = generateKeyMaterial(req.Algorithm)
		if err != nil {
			return nil, err
		}
		encMat, err = s.wrapMaterial(backendID, keyID, 1, material)
		if err != nil {
			return nil, err
		}
	}

	key := &models.ManagedKey{
		ID:             keyID,
		TenantID:       tenantID,
		BackendID:      backendID,
		BackendType:    backendType,
		ExternalRef:    externalRef,
		ExternalKeyID:  externalKeyID,
		ExternalAlias:  externalAlias,
		CloudRegion:    cloudRegion,
		KeyMode:        keyMode,
		Name:           req.Name,
		Description:    req.Description,
		Algorithm:      info.Name,
		KeyType:        info.KeyType,
		IsPQC:          info.IsPQC,
		State:          state,
		CurrentVersion: 1,
		Usages:         usages,
		Origin:         origin,
		Tags:           req.Tags,
		CreatedBy:      req.CreatedBy,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	ver := &models.KeyVersion{
		ID:                 uuid.New().String(),
		KeyID:              keyID,
		Version:            1,
		Algorithm:          info.Name,
		EncryptedMaterial:  encMat,
		PublicKey:          pubKey,
		ExternalVersionURI: externalRef,
		State:              state,
		CreatedAt:          now,
	}

	// Write-Ahead Log BEFORE committing
	if err := s.appendWAL(wal.OpKeyCreate, "kms/"+key.Name, req.CreatedBy, map[string]interface{}{
		"key_id":       key.ID,
		"tenant_id":    key.TenantID,
		"backend_id":   key.BackendID,
		"backend_type": key.BackendType,
		"key_mode":     key.KeyMode,
		"external_ref": key.ExternalRef,
		"algorithm":    key.Algorithm,
		"is_pqc":       key.IsPQC,
		"origin":       key.Origin,
		"version":      1,
	}); err != nil {
		return nil, fmt.Errorf("kms: wal append: %w", err)
	}

	if err := s.storeForBackend(backendType).SaveKey(key, ver); err != nil {
		return nil, err
	}
	return key, nil
}

// ImportKey registers externally provided key material (BYOK or KMIP Register).
func (s *Service) ImportKey(req CreateKeyRequest, rawMaterial, publicKey []byte) (*models.ManagedKey, error) {
	info, ok := lookupAlgorithm(req.Algorithm)
	if !ok {
		return nil, fmt.Errorf("kms: unsupported algorithm %q", req.Algorithm)
	}
	if len(rawMaterial) == 0 {
		return nil, errors.New("kms: key material is required")
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = "byok-" + uuid.New().String()[:8]
	}
	tenantID := req.TenantID
	if tenantID == "" {
		tenantID = "default"
	}
	backendID := req.BackendID
	if backendID == "" {
		backendID = "postgres"
	}
	prov, err := s.getProvider(backendID)
	if err != nil {
		return nil, err
	}
	backendType := string(prov.Info().Type)

	now := time.Now().UTC()
	keyID := uuid.New().String()
	usages := req.Usages
	if len(usages) == 0 {
		usages = info.DefaultUsages
	}
	origin := req.Origin
	if origin == "" {
		origin = "external"
	}
	state := req.InitialState
	if state == "" {
		state = models.KeyStateActive
	}

	encMat, err := s.wrapMaterial(backendID, keyID, 1, rawMaterial)
	if err != nil {
		return nil, err
	}

	key := &models.ManagedKey{
		ID:             keyID,
		TenantID:       tenantID,
		BackendID:      backendID,
		BackendType:    backendType,
		Name:           req.Name,
		Description:    req.Description,
		Algorithm:      info.Name,
		KeyType:        info.KeyType,
		IsPQC:          info.IsPQC,
		State:          state,
		CurrentVersion: 1,
		Usages:         usages,
		Origin:         origin,
		Tags:           req.Tags,
		CreatedBy:      req.CreatedBy,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	ver := &models.KeyVersion{
		ID:                uuid.New().String(),
		KeyID:             keyID,
		Version:           1,
		Algorithm:         info.Name,
		EncryptedMaterial: encMat,
		PublicKey:         publicKey,
		State:             state,
		CreatedAt:         now,
	}

	if err := s.appendWAL(wal.OpKeyImport, "kms/"+key.Name, req.CreatedBy, map[string]interface{}{
		"key_id":     key.ID,
		"tenant_id":  key.TenantID,
		"backend_id": key.BackendID,
		"algorithm":  key.Algorithm,
		"origin":     origin,
	}); err != nil {
		return nil, fmt.Errorf("kms: wal append: %w", err)
	}

	if err := s.storeForBackend(backendType).SaveKey(key, ver); err != nil {
		return nil, err
	}
	return key, nil
}

// RotateKey generates a fresh key version while retaining older versions for decryption/verification.
func (s *Service) RotateKey(idOrName, actor string) (*models.ManagedKey, error) {
	if s.IsSealed() {
		return nil, ErrSealed
	}
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return nil, err
	}
	if key.State == models.KeyStateDestroyed {
		return nil, ErrKeyDestroyed
	}

	nextVer := key.CurrentVersion + 1
	var (
		encMat        []byte
		pubKey        []byte
		extVersionURI = key.ExternalRef
	)

	if key.KeyMode == "cloud-native" || key.KeyMode == "cloud-byok" {
		prov, err := s.getProvider(key.BackendID)
		if err != nil {
			return nil, err
		}
		provisioner, ok := prov.(backends.CloudKeyProvisioner)
		if !ok {
			return nil, fmt.Errorf("kms: backend %q does not support cloud CMK rotation", key.BackendID)
		}
		var byokMat []byte
		if key.KeyMode == "cloud-byok" {
			byokMat, pubKey, err = generateKeyMaterial(AlgAES256GCM)
			if err != nil {
				return nil, err
			}
			bk, bkErr := s.currentBarrierKey()
			if bkErr != nil {
				return nil, bkErr
			}
			encMat, err = encryptAESGCM(bk, byokMat, []byte(fmt.Sprintf("%s:v%d", key.ID, nextVer)))
			if err != nil {
				return nil, err
			}
		}
		cloudRes, err := provisioner.RotateCloudKey(context.Background(), key.ExternalKeyID, key.Name, key.KeyMode, byokMat)
		if err != nil {
			return nil, fmt.Errorf("kms: cloud CMK rotate failed: %w", err)
		}
		if cloudRes != nil && cloudRes.ExternalKeyURI != "" {
			key.ExternalRef = cloudRes.ExternalKeyURI
			extVersionURI = cloudRes.ExternalKeyURI
		}
	} else {
		material, pk, err := generateKeyMaterial(key.Algorithm)
		if err != nil {
			return nil, err
		}
		pubKey = pk
		encMat, err = s.wrapMaterial(key.BackendID, key.ID, nextVer, material)
		if err != nil {
			return nil, err
		}
	}

	now := time.Now().UTC()
	ver := &models.KeyVersion{
		ID:                 uuid.New().String(),
		KeyID:              key.ID,
		Version:            nextVer,
		Algorithm:          key.Algorithm,
		EncryptedMaterial:  encMat,
		PublicKey:          pubKey,
		ExternalVersionURI: extVersionURI,
		State:              models.KeyStateActive,
		CreatedAt:          now,
	}
	key.CurrentVersion = nextVer
	key.State = models.KeyStateActive
	key.RotatedAt = &now
	key.UpdatedAt = now

	if err := s.appendWAL(wal.OpKeyRotate, "kms/"+key.Name, actor, map[string]interface{}{
		"key_id":       key.ID,
		"backend_id":   key.BackendID,
		"external_ref": key.ExternalRef,
		"version":      nextVer,
	}); err != nil {
		return nil, err
	}

	if err := st.AddVersion(key, ver); err != nil {
		return nil, err
	}
	return key, nil
}

// SetKeyState transitions a key between NIST/KMIP lifecycle states.
// When dual-control quorum enforcement is enabled, direct transition to Destroyed
// is rejected with ErrQuorumRequired across REST, KMIP, and CLI.
func (s *Service) SetKeyState(idOrName string, newState models.KeyState, actor string) (*models.ManagedKey, error) {
	return s.setKeyState(idOrName, newState, actor, false)
}

// DestroyKeyWithQuorum destroys a key after a second distinct administrator approves a quorum request.
func (s *Service) DestroyKeyWithQuorum(idOrName, requester, approver string) (*models.ManagedKey, error) {
	if requester == "" || approver == "" || requester == approver {
		return nil, errors.New("kms: dual-control quorum requires two distinct administrators")
	}
	return s.setKeyState(idOrName, models.KeyStateDestroyed, fmt.Sprintf("quorum:%s+%s", requester, approver), true)
}

func (s *Service) setKeyState(idOrName string, newState models.KeyState, actor string, quorumApproved bool) (*models.ManagedKey, error) {
	if s.IsSealed() {
		return nil, ErrSealed
	}
	if newState == models.KeyStateDestroyed && !quorumApproved && s.quorumEnforced != nil && s.quorumEnforced() {
		return nil, ErrQuorumRequired
	}
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return nil, err
	}
	if key.State == models.KeyStateDestroyed {
		return nil, ErrKeyDestroyed
	}

	// Mirror NIST/KMIP lifecycle transitions to the external Cloud KMS before committing locally
	if key.KeyMode == "cloud-native" || key.KeyMode == "cloud-byok" {
		if prov, err := s.getProvider(key.BackendID); err == nil {
			if provisioner, ok := prov.(backends.CloudKeyProvisioner); ok {
				switch newState {
				case models.KeyStateActive:
					if err := provisioner.SetCloudKeyEnabled(context.Background(), key.ExternalKeyID, key.ExternalRef, true); err != nil {
						return nil, fmt.Errorf("kms: enable cloud CMK failed: %w", err)
					}
				case models.KeyStateDeactivated:
					if err := provisioner.SetCloudKeyEnabled(context.Background(), key.ExternalKeyID, key.ExternalRef, false); err != nil {
						return nil, fmt.Errorf("kms: disable cloud CMK failed: %w", err)
					}
				case models.KeyStateCompromised:
					// Immediate kill-switch: purges BYOK material in AWS or disables CMK immediately
					if err := provisioner.DestroyCloudKey(context.Background(), key.ExternalKeyID, key.ExternalRef, key.KeyMode, true); err != nil {
						return nil, fmt.Errorf("kms: compromise kill-switch on cloud CMK failed: %w", err)
					}
				case models.KeyStateDestroyed:
					if err := provisioner.DestroyCloudKey(context.Background(), key.ExternalKeyID, key.ExternalRef, key.KeyMode, false); err != nil {
						return nil, fmt.Errorf("kms: destroy cloud CMK failed: %w", err)
					}
				}
			}
		}
	}

	now := time.Now().UTC()
	key.State = newState
	key.UpdatedAt = now

	op := wal.OpKeyState
	if newState == models.KeyStateDestroyed {
		op = wal.OpKeyDestroy
		key.DestroyedAt = &now
	}

	if err := s.appendWAL(op, "kms/"+key.Name, actor, map[string]interface{}{
		"key_id":       key.ID,
		"state":        string(newState),
		"external_ref": key.ExternalRef,
	}); err != nil {
		return nil, err
	}

	if newState == models.KeyStateDestroyed {
		if err := st.WipeKeyMaterial(key.ID); err != nil {
			return nil, err
		}
	}
	if err := st.UpdateKey(key); err != nil {
		return nil, err
	}
	return key, nil
}

func (s *Service) GetKey(idOrName string) (*models.ManagedKey, error) {
	key, _, err := s.findKeyAndStore(idOrName)
	return key, err
}

// ListKeys returns keys across persistent and ephemeral memory backends (optionally filtered by tenant).
func (s *Service) ListKeys() ([]models.ManagedKey, error) {
	return s.ListKeysByTenant("")
}

func (s *Service) ListKeysByTenant(tenantID string) ([]models.ManagedKey, error) {
	dbKeys, err := s.store.ListKeys()
	if err != nil {
		return nil, err
	}
	memKeys, _ := s.memStore.ListKeys()
	all := make([]models.ManagedKey, 0, len(dbKeys)+len(memKeys))
	for _, k := range append(dbKeys, memKeys...) {
		if k.TenantID == "" {
			k.TenantID = "default"
		}
		if k.BackendID == "" {
			k.BackendID = "postgres"
			k.BackendType = string(backends.TypePostgres)
		}
		if tenantID == "" || tenantID == "all" || k.TenantID == tenantID {
			all = append(all, k)
		}
	}
	return all, nil
}

func (s *Service) ListVersions(idOrName string) ([]models.KeyVersion, error) {
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return nil, err
	}
	return st.ListVersions(key.ID)
}

// GetPublicKey returns the current version's public key bytes.
func (s *Service) GetPublicKey(idOrName string) ([]byte, *models.ManagedKey, error) {
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return nil, nil, err
	}
	ver, err := st.GetVersion(key.ID, key.CurrentVersion)
	if err != nil {
		return nil, nil, err
	}
	return ver.PublicKey, key, nil
}

// ExportRawMaterial returns decrypted raw key material (used by authorized KMIP Get).
func (s *Service) ExportRawMaterial(idOrName string) ([]byte, []byte, *models.ManagedKey, error) {
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return nil, nil, nil, err
	}
	if key.State == models.KeyStateDestroyed {
		return nil, nil, nil, ErrKeyDestroyed
	}
	ver, err := st.GetVersion(key.ID, key.CurrentVersion)
	if err != nil {
		return nil, nil, nil, err
	}
	mat, err := s.unwrapMaterial(key.BackendID, key.ID, ver.Version, ver.EncryptedMaterial)
	if err != nil {
		return nil, nil, nil, err
	}
	return mat, ver.PublicKey, key, nil
}

// Encrypt encrypts plaintext using the key's active current version.
// Returns versioned ciphertext: "ck:v<N>:<base64>".
func (s *Service) Encrypt(idOrName string, plaintext, aad []byte) (string, int, error) {
	if s.IsSealed() {
		return "", 0, ErrSealed
	}
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return "", 0, err
	}
	if key.State != models.KeyStateActive {
		return "", 0, fmt.Errorf("%w: state is %s", ErrKeyNotActive, key.State)
	}
	if key.KeyMode == "cloud-native" || key.KeyMode == "cloud-byok" {
		prov, err := s.getProvider(key.BackendID)
		if err != nil {
			return "", 0, err
		}
		provisioner, ok := prov.(backends.CloudKeyProvisioner)
		if !ok {
			return "", 0, fmt.Errorf("kms: backend %q does not support cloud CMK encrypt", key.BackendID)
		}
		ct, err := provisioner.EncryptWithCloudKey(context.Background(), key.ExternalKeyID, key.ExternalRef, plaintext, aad)
		if err != nil {
			return "", 0, err
		}
		return fmt.Sprintf("ck:v%d:%s", key.CurrentVersion, base64.StdEncoding.EncodeToString(ct)), key.CurrentVersion, nil
	}
	ver, err := st.GetVersion(key.ID, key.CurrentVersion)
	if err != nil {
		return "", 0, err
	}
	mat, err := s.unwrapMaterial(key.BackendID, key.ID, ver.Version, ver.EncryptedMaterial)
	if err != nil {
		return "", 0, err
	}
	ct, err := encryptWithMaterial(key.Algorithm, mat, ver.PublicKey, plaintext, aad)
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("ck:v%d:%s", ver.Version, base64.StdEncoding.EncodeToString(ct)), ver.Version, nil
}

// Decrypt decrypts a versioned ciphertext ("ck:v<N>:<base64>") or raw bytes with current version.
func (s *Service) Decrypt(idOrName, ciphertext string, aad []byte) ([]byte, error) {
	if s.IsSealed() {
		return nil, ErrSealed
	}
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return nil, err
	}
	if key.State == models.KeyStateDestroyed {
		return nil, ErrKeyDestroyed
	}

	version := key.CurrentVersion
	rawB64 := ciphertext
	if strings.HasPrefix(ciphertext, "ck:v") {
		parts := strings.SplitN(ciphertext, ":", 3)
		if len(parts) != 3 {
			return nil, errors.New("kms: malformed versioned ciphertext")
		}
		if _, err := fmt.Sscanf(parts[1], "v%d", &version); err != nil {
			return nil, fmt.Errorf("kms: invalid ciphertext version: %w", err)
		}
		rawB64 = parts[2]
	}

	rawCT, err := base64.StdEncoding.DecodeString(rawB64)
	if err != nil {
		return nil, fmt.Errorf("kms: decode ciphertext: %w", err)
	}

	if key.KeyMode == "cloud-native" || key.KeyMode == "cloud-byok" {
		prov, err := s.getProvider(key.BackendID)
		if err != nil {
			return nil, err
		}
		provisioner, ok := prov.(backends.CloudKeyProvisioner)
		if !ok {
			return nil, fmt.Errorf("kms: backend %q does not support cloud CMK decrypt", key.BackendID)
		}
		return provisioner.DecryptWithCloudKey(context.Background(), key.ExternalKeyID, key.ExternalRef, rawCT, aad)
	}

	ver, err := st.GetVersion(key.ID, version)
	if err != nil {
		return nil, err
	}
	mat, err := s.unwrapMaterial(key.BackendID, key.ID, ver.Version, ver.EncryptedMaterial)
	if err != nil {
		return nil, err
	}
	return decryptWithMaterial(key.Algorithm, mat, rawCT, aad)
}

// Encapsulate performs PQC/Hybrid KEM encapsulation, returning (ciphertext, sharedSecret, version).
func (s *Service) Encapsulate(idOrName string) ([]byte, []byte, int, error) {
	if s.IsSealed() {
		return nil, nil, 0, ErrSealed
	}
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return nil, nil, 0, err
	}
	if key.State != models.KeyStateActive {
		return nil, nil, 0, fmt.Errorf("%w: state is %s", ErrKeyNotActive, key.State)
	}
	ver, err := st.GetVersion(key.ID, key.CurrentVersion)
	if err != nil {
		return nil, nil, 0, err
	}
	ct, ss, err := encapsulateWithPubKey(key.Algorithm, ver.PublicKey)
	return ct, ss, ver.Version, err
}

// Decapsulate recovers the shared secret for a PQC/Hybrid KEM ciphertext.
func (s *Service) Decapsulate(idOrName string, kemCiphertext []byte, version int) ([]byte, error) {
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return nil, err
	}
	if key.State == models.KeyStateDestroyed {
		return nil, ErrKeyDestroyed
	}
	if version <= 0 {
		version = key.CurrentVersion
	}
	ver, err := st.GetVersion(key.ID, version)
	if err != nil {
		return nil, err
	}
	mat, err := s.unwrapMaterial(key.BackendID, key.ID, ver.Version, ver.EncryptedMaterial)
	if err != nil {
		return nil, err
	}
	return decapsulateWithMaterial(key.Algorithm, mat, kemCiphertext)
}

// Sign signs a message (classical, HMAC, or Post-Quantum ML-DSA-65/87).
func (s *Service) Sign(idOrName string, message []byte) ([]byte, int, error) {
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return nil, 0, err
	}
	if key.State != models.KeyStateActive {
		return nil, 0, fmt.Errorf("%w: state is %s", ErrKeyNotActive, key.State)
	}
	ver, err := st.GetVersion(key.ID, key.CurrentVersion)
	if err != nil {
		return nil, 0, err
	}
	mat, err := s.unwrapMaterial(key.BackendID, key.ID, ver.Version, ver.EncryptedMaterial)
	if err != nil {
		return nil, 0, err
	}
	sig, err := signWithMaterial(key.Algorithm, mat, message)
	return sig, ver.Version, err
}

// Verify verifies a signature or MAC against a managed key.
func (s *Service) Verify(idOrName string, message, signature []byte, version int) (bool, error) {
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return false, err
	}
	if key.State == models.KeyStateDestroyed {
		return false, ErrKeyDestroyed
	}
	if version <= 0 {
		version = key.CurrentVersion
	}
	ver, err := st.GetVersion(key.ID, version)
	if err != nil {
		return false, err
	}
	mat, err := s.unwrapMaterial(key.BackendID, key.ID, ver.Version, ver.EncryptedMaterial)
	if err != nil {
		return false, err
	}
	return verifyWithMaterial(key.Algorithm, mat, ver.PublicKey, message, signature)
}
