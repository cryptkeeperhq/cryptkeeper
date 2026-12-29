package transform

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/cryptkeeperhq/cryptkeeper/internal/kms"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
	"github.com/go-pg/pg/v10"
	"github.com/google/uuid"
	ubiqfpe "gitlab.com/ubiqsecurity/ubiq-fpe-go"
)

const (
	TypeFPE          = "fpe"
	TypeBlindIndex   = "blind-index"
	TypeMasking      = "masking"
	TypeTokenization = "tokenization"

	AlgFF1  = "ff1"   // NIST SP 800-38G recommended FPE (10-round Feistel)
	AlgFF31 = "ff3-1" // Legacy FF3-1 (deprecated by NIST, retained for compatibility)

	AlphabetNumeric      = "0123456789"
	AlphabetAlphanumeric = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

// TemplateSpec describes a built-in data transformation template.
type TemplateSpec struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Alphabet    string `json:"alphabet"`
	Example     string `json:"example"`
	Description string `json:"description"`
	KeepFirst   int    `json:"keep_first,omitempty"`
	KeepLast    int    `json:"keep_last,omitempty"`
}

func BuiltInTemplates() []TemplateSpec {
	return []TemplateSpec{
		{ID: "credit-card", Name: "Credit Card (Full 16-digit)", Alphabet: AlphabetNumeric, Example: "4532-0151-1283-0366", Description: "Encrypts all 16 digits with FF1 while preserving dashes/spaces"},
		{ID: "credit-card-bin", Name: "Credit Card PCI-DSS (Keep BIN 6 + Last 4)", Alphabet: AlphabetNumeric, Example: "4532-0151-1283-0366", Description: "Preserves first 6 (BIN) and last 4 digits; FF1-encrypts only the middle 6 digits", KeepFirst: 6, KeepLast: 4},
		{ID: "ssn", Name: "US SSN (9-digit)", Alphabet: AlphabetNumeric, Example: "123-45-6789", Description: "Preserves XXX-XX-XXXX hyphen format"},
		{ID: "numeric", Name: "Numeric ID", Alphabet: AlphabetNumeric, Example: "9876543210", Description: "Format-preserving digits only"},
		{ID: "alphanumeric", Name: "Alphanumeric ID", Alphabet: AlphabetAlphanumeric, Example: "ACCT-9283-XYZ1", Description: "Format-preserving letters & digits, preserves separators"},
		{ID: "email", Name: "Email Address", Alphabet: AlphabetAlphanumeric, Example: "alice@example.com", Description: "Blind-indexes, masks, or tokenizes email addresses"},
	}
}

// Store abstracts Transformation and TokenRecord persistence.
type Store interface {
	SaveTransformation(t *models.Transformation) error
	GetTransformation(idOrName string) (*models.Transformation, error)
	ListTransformations() ([]models.Transformation, error)
	DeleteTransformation(id string) error
	SaveToken(rec *models.TokenRecord) error
	GetToken(tok string) (*models.TokenRecord, error)
	GetTokenByHash(transformationID, valueHash string) (*models.TokenRecord, error)
}

type PostgresStore struct{ DB *pg.DB }

func (s *PostgresStore) SaveTransformation(t *models.Transformation) error {
	_, err := s.DB.Model(t).Insert()
	return err
}

func (s *PostgresStore) GetTransformation(idOrName string) (*models.Transformation, error) {
	var t models.Transformation
	if err := s.DB.Model(&t).Where("id = ? OR name = ?", idOrName, idOrName).First(); err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *PostgresStore) ListTransformations() ([]models.Transformation, error) {
	var list []models.Transformation
	if err := s.DB.Model(&list).Order("created_at DESC").Select(); err != nil {
		return nil, err
	}
	if list == nil {
		list = []models.Transformation{}
	}
	return list, nil
}

func (s *PostgresStore) DeleteTransformation(id string) error {
	_, err := s.DB.Model((*models.Transformation)(nil)).Where("id = ?", id).Delete()
	return err
}

func (s *PostgresStore) SaveToken(rec *models.TokenRecord) error {
	_, err := s.DB.Model(rec).Insert()
	return err
}

func (s *PostgresStore) GetToken(tok string) (*models.TokenRecord, error) {
	var rec models.TokenRecord
	if err := s.DB.Model(&rec).Where("token = ?", tok).First(); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *PostgresStore) GetTokenByHash(transformationID, valueHash string) (*models.TokenRecord, error) {
	var rec models.TokenRecord
	err := s.DB.Model(&rec).
		Where("transformation_id = ? AND value_hash = ?", transformationID, valueHash).
		WhereGroup(func(q *pg.Query) (*pg.Query, error) {
			return q.Where("expires_at IS NULL").WhereOr("expires_at > ?", time.Now().UTC()), nil
		}).
		Order("created_at DESC").
		First()
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

type MemoryStore struct {
	mu     sync.RWMutex
	trans  map[string]*models.Transformation
	tokens map[string]*models.TokenRecord
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		trans:  make(map[string]*models.Transformation),
		tokens: make(map[string]*models.TokenRecord),
	}
}

func (m *MemoryStore) SaveTransformation(t *models.Transformation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *t
	m.trans[t.ID] = &cp
	return nil
}

func (m *MemoryStore) GetTransformation(idOrName string) (*models.Transformation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, t := range m.trans {
		if t.ID == idOrName || t.Name == idOrName {
			cp := *t
			return &cp, nil
		}
	}
	return nil, errors.New("transform: transformation not found")
}

func (m *MemoryStore) ListTransformations() ([]models.Transformation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]models.Transformation, 0, len(m.trans))
	for _, t := range m.trans {
		out = append(out, *t)
	}
	return out, nil
}

func (m *MemoryStore) DeleteTransformation(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.trans, id)
	return nil
}

func (m *MemoryStore) SaveToken(rec *models.TokenRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *rec
	m.tokens[rec.Token] = &cp
	return nil
}

func (m *MemoryStore) GetToken(tok string) (*models.TokenRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if rec, ok := m.tokens[tok]; ok {
		cp := *rec
		return &cp, nil
	}
	return nil, errors.New("transform: token not found")
}

func (m *MemoryStore) GetTokenByHash(transformationID, valueHash string) (*models.TokenRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now().UTC()
	for _, rec := range m.tokens {
		if rec.TransformationID == transformationID && rec.ValueHash == valueHash {
			if rec.ExpiresAt == nil || now.Before(*rec.ExpiresAt) {
				cp := *rec
				return &cp, nil
			}
		}
	}
	return nil, errors.New("transform: convergent token not found")
}

// Service implements CryptKeeper's Transform Engine (NIST FF1 FPE, Blind Indexing,
// Masking, Convergent/Expiring Tokenization, Batch/JSON Field Transform, and LLM PII Redaction).
type Service struct {
	store Store
	kms   *kms.Service
	wal   *wal.WAL
}

func NewService(store Store, kmsSvc *kms.Service, w *wal.WAL) *Service {
	return &Service{store: store, kms: kmsSvc, wal: w}
}

type CreateRequest struct {
	Name        string `json:"name"`
	Type        string `json:"type"`      // fpe, blind-index, masking, tokenization
	Algorithm   string `json:"algorithm"` // ff1 (default for fpe), ff3-1 (legacy)
	KeyID       string `json:"key_id"`
	Template    string `json:"template"`
	Alphabet    string `json:"alphabet"`
	MaskingChar string `json:"masking_char"`
	KeepFirst   int    `json:"keep_first"`
	KeepLast    int    `json:"keep_last"`
	Convergent  bool   `json:"convergent"`
	TTLSeconds  int    `json:"ttl_seconds"`
	TenantID    string `json:"tenant_id"`
	CreatedBy   string `json:"created_by"`
}

func (s *Service) CreateTransformation(req CreateRequest) (*models.Transformation, error) {
	if strings.TrimSpace(req.Name) == "" {
		return nil, errors.New("transform: name is required")
	}
	if req.Type == "" {
		req.Type = TypeFPE
	}
	if req.Type == TypeFPE {
		if req.Algorithm == "" {
			req.Algorithm = AlgFF1
		}
		if req.Algorithm != AlgFF1 && req.Algorithm != AlgFF31 {
			return nil, fmt.Errorf("transform: unsupported FPE algorithm %q (use ff1 or ff3-1)", req.Algorithm)
		}
	}
	if req.Template == "" {
		req.Template = "credit-card"
	}
	if req.TenantID == "" {
		req.TenantID = "default"
	}
	if req.MaskingChar == "" {
		req.MaskingChar = "*"
	}

	alphabet := req.Alphabet
	keepFirst := req.KeepFirst
	keepLast := req.KeepLast
	for _, tpl := range BuiltInTemplates() {
		if tpl.ID == req.Template {
			if alphabet == "" {
				alphabet = tpl.Alphabet
			}
			if keepFirst == 0 && tpl.KeepFirst > 0 {
				keepFirst = tpl.KeepFirst
			}
			if keepLast == 0 && tpl.KeepLast > 0 {
				keepLast = tpl.KeepLast
			}
			break
		}
	}
	if alphabet == "" {
		alphabet = AlphabetAlphanumeric
	}

	var keyName string
	if req.Type == TypeFPE || req.Type == TypeTokenization || req.Type == TypeBlindIndex {
		if req.KeyID == "" {
			return nil, fmt.Errorf("transform: %s requires a backing KMS key_id", req.Type)
		}
		k, err := s.kms.GetKey(req.KeyID)
		if err != nil {
			return nil, fmt.Errorf("transform: backing key lookup failed: %w", err)
		}
		req.KeyID = k.ID
		keyName = k.Name
	}

	tweakLen := 16
	if req.Algorithm == AlgFF31 {
		tweakLen = 7
	}
	tweakBytes := make([]byte, tweakLen)
	_, _ = rand.Read(tweakBytes)

	t := &models.Transformation{
		ID:          uuid.New().String(),
		TenantID:    req.TenantID,
		Name:        req.Name,
		Type:        req.Type,
		Algorithm:   req.Algorithm,
		KeyID:       req.KeyID,
		KeyName:     keyName,
		Template:    req.Template,
		Alphabet:    alphabet,
		MaskingChar: req.MaskingChar,
		KeepFirst:   keepFirst,
		KeepLast:    keepLast,
		Convergent:  req.Convergent,
		TTLSeconds:  req.TTLSeconds,
		Tweak:       hex.EncodeToString(tweakBytes),
		CreatedBy:   req.CreatedBy,
		CreatedAt:   time.Now().UTC(),
	}

	if s.wal != nil {
		_, _ = s.wal.Append("TRANSFORM_CREATE", "transform/"+t.Name, req.CreatedBy, map[string]interface{}{
			"id": t.ID, "type": t.Type, "algorithm": t.Algorithm, "template": t.Template, "key_id": t.KeyID,
		})
	}
	if err := s.store.SaveTransformation(t); err != nil {
		return nil, err
	}
	return t, nil
}

func (s *Service) ListTransformations() ([]models.Transformation, error) {
	return s.store.ListTransformations()
}

func (s *Service) DeleteTransformation(id string) error {
	return s.store.DeleteTransformation(id)
}

func (s *Service) effectiveAlgorithm(t *models.Transformation) string {
	if t.Algorithm == AlgFF31 {
		return AlgFF31
	}
	return AlgFF1
}

func (s *Service) deriveTweak(t *models.Transformation, recordTweak string, wantLen int) []byte {
	base, err := hex.DecodeString(t.Tweak)
	if err != nil || len(base) == 0 {
		base = make([]byte, wantLen)
	}
	if recordTweak == "" {
		if len(base) == wantLen {
			return base
		}
		h := sha256.Sum256(base)
		return h[:wantLen]
	}
	h := sha256.Sum256(append(append(base, ':'), []byte(recordTweak)...))
	return h[:wantLen]
}

func (s *Service) ff1ClientFor(t *models.Transformation, recordTweak string) (*ubiqfpe.FF1, error) {
	rawMat, _, _, err := s.kms.ExportRawMaterial(t.KeyID)
	if err != nil {
		return nil, err
	}
	keyHash := sha256.Sum256(append([]byte("cryptkeeper:fpe:ff1:"), rawMat...))
	twk := s.deriveTweak(t, recordTweak, 16)
	return ubiqfpe.NewFF1(keyHash[:], twk, 0, 128, len(t.Alphabet), t.Alphabet)
}

func (s *Service) ff31ClientFor(t *models.Transformation, recordTweak string) (*ubiqfpe.FF3_1, error) {
	rawMat, _, _, err := s.kms.ExportRawMaterial(t.KeyID)
	if err != nil {
		return nil, err
	}
	keyHash := sha256.Sum256(append([]byte("cryptkeeper:fpe:ff3-1:"), rawMat...))
	twk := s.deriveTweak(t, recordTweak, 7)
	return ubiqfpe.NewFF3_1(keyHash[:], twk, len(t.Alphabet), t.Alphabet)
}

// Encode transforms plaintext using default tweak.
func (s *Service) Encode(transformationIDOrName, value string) (string, error) {
	return s.EncodeWithTweak(transformationIDOrName, value, "")
}

// EncodeWithTweak transforms plaintext with an optional per-record context tweak.
func (s *Service) EncodeWithTweak(transformationIDOrName, value, recordTweak string) (string, error) {
	t, err := s.store.GetTransformation(transformationIDOrName)
	if err != nil {
		return "", err
	}

	switch t.Type {
	case TypeFPE:
		return s.encodeFPE(t, value, recordTweak)
	case TypeBlindIndex:
		return s.computeBlindIndex(t, value, recordTweak)
	case TypeMasking:
		return applyMasking(t, value), nil
	case TypeTokenization:
		return s.encodeToken(t, value)
	default:
		return "", fmt.Errorf("transform: unsupported type %q", t.Type)
	}
}

// Decode reverses FPE or Tokenization using default tweak.
func (s *Service) Decode(transformationIDOrName, encodedValue string) (string, error) {
	return s.DecodeWithTweak(transformationIDOrName, encodedValue, "")
}

// DecodeWithTweak reverses FPE or Tokenization with an optional per-record tweak.
func (s *Service) DecodeWithTweak(transformationIDOrName, encodedValue, recordTweak string) (string, error) {
	t, err := s.store.GetTransformation(transformationIDOrName)
	if err != nil {
		return "", err
	}

	switch t.Type {
	case TypeFPE:
		return s.decodeFPE(t, encodedValue, recordTweak)
	case TypeBlindIndex:
		return "", errors.New("transform: blind-index is one-way deterministic pseudonymization and cannot be decoded")
	case TypeMasking:
		return "", errors.New("transform: masking is one-way and cannot be decoded")
	case TypeTokenization:
		return s.decodeToken(t, encodedValue)
	default:
		return "", fmt.Errorf("transform: unsupported type %q", t.Type)
	}
}

func (s *Service) computeBlindIndex(t *models.Transformation, value, recordTweak string) (string, error) {
	rawMat, _, _, err := s.kms.ExportRawMaterial(t.KeyID)
	if err != nil {
		return "", err
	}
	derived := sha256.Sum256(append([]byte("cryptkeeper:blind-index:"+t.ID+":"), rawMat...))
	mac := hmac.New(sha256.New, derived[:])
	normalized := strings.TrimSpace(value)
	if t.Template == "email" {
		normalized = strings.ToLower(normalized)
	}
	mac.Write([]byte(normalized))
	if recordTweak != "" {
		mac.Write([]byte("|"))
		mac.Write([]byte(recordTweak))
	}
	sum := mac.Sum(nil)
	return "idx_" + hex.EncodeToString(sum[:16]), nil
}

func (s *Service) encodeToken(t *models.Transformation, value string) (string, error) {
	var valHash string
	if t.Convergent {
		rawMat, _, _, err := s.kms.ExportRawMaterial(t.KeyID)
		if err != nil {
			return "", err
		}
		derived := sha256.Sum256(append([]byte("cryptkeeper:tok-convergent:"+t.ID+":"), rawMat...))
		mac := hmac.New(sha256.New, derived[:])
		mac.Write([]byte(value))
		valHash = hex.EncodeToString(mac.Sum(nil))
		if existing, err := s.store.GetTokenByHash(t.ID, valHash); err == nil && existing != nil {
			return existing.Token, nil
		}
	}

	ct, _, err := s.kms.Encrypt(t.KeyID, []byte(value), []byte("transform:"+t.ID))
	if err != nil {
		return "", err
	}
	tokBytes := make([]byte, 12)
	_, _ = rand.Read(tokBytes)
	tok := "tok_" + hex.EncodeToString(tokBytes)

	var expiresAt *time.Time
	if t.TTLSeconds > 0 {
		exp := time.Now().UTC().Add(time.Duration(t.TTLSeconds) * time.Second)
		expiresAt = &exp
	}

	if err := s.store.SaveToken(&models.TokenRecord{
		ID:               uuid.New().String(),
		TransformationID: t.ID,
		Token:            tok,
		ValueHash:        valHash,
		Ciphertext:       ct,
		ExpiresAt:        expiresAt,
		CreatedAt:        time.Now().UTC(),
	}); err != nil {
		return "", err
	}
	return tok, nil
}

func (s *Service) decodeToken(t *models.Transformation, encodedValue string) (string, error) {
	rec, err := s.store.GetToken(encodedValue)
	if err != nil {
		return "", err
	}
	if rec.ExpiresAt != nil && time.Now().UTC().After(*rec.ExpiresAt) {
		return "", errors.New("transform: token has expired")
	}
	pt, err := s.kms.Decrypt(t.KeyID, rec.Ciphertext, []byte("transform:"+t.ID))
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// encodeFPE strips non-alphabet separators, optionally preserves KeepFirst/KeepLast
// (e.g. PCI-DSS 6-digit BIN + last 4), encrypts the middle slice with FF1 (or legacy FF3-1),
// and re-inserts separators at their exact original positions.
func (s *Service) encodeFPE(t *models.Transformation, value, recordTweak string) (string, error) {
	core, positions := extractCore(value, t.Alphabet)
	coreRunes := []rune(core)
	keepFirst := maxInt(0, t.KeepFirst)
	keepLast := maxInt(0, t.KeepLast)
	if keepFirst+keepLast >= len(coreRunes) {
		return "", fmt.Errorf("transform: keep_first (%d) + keep_last (%d) must be less than core length (%d)", keepFirst, keepLast, len(coreRunes))
	}

	prefix := string(coreRunes[:keepFirst])
	middle := string(coreRunes[keepFirst : len(coreRunes)-keepLast])
	suffix := string(coreRunes[len(coreRunes)-keepLast:])

	var encMiddle string
	var err error
	if s.effectiveAlgorithm(t) == AlgFF31 {
		if len([]rune(middle)) < 4 {
			return "", fmt.Errorf("transform: FF3-1 requires at least 4 encryptable characters (got %d)", len([]rune(middle)))
		}
		client, cerr := s.ff31ClientFor(t, recordTweak)
		if cerr != nil {
			return "", cerr
		}
		encMiddle, err = client.Encrypt(middle, nil)
	} else {
		if len([]rune(middle)) < 6 && len(t.Alphabet) <= 10 {
			return "", fmt.Errorf("transform: NIST FF1 requires at least 6 digits in the encrypted slice (got %d)", len([]rune(middle)))
		}
		client, cerr := s.ff1ClientFor(t, recordTweak)
		if cerr != nil {
			return "", cerr
		}
		encMiddle, err = client.Encrypt(middle, nil)
	}
	if err != nil {
		return "", fmt.Errorf("transform: %s encrypt: %w", s.effectiveAlgorithm(t), err)
	}
	return reinsertSeparators(prefix+encMiddle+suffix, positions, value), nil
}

func (s *Service) decodeFPE(t *models.Transformation, encoded, recordTweak string) (string, error) {
	core, positions := extractCore(encoded, t.Alphabet)
	coreRunes := []rune(core)
	keepFirst := maxInt(0, t.KeepFirst)
	keepLast := maxInt(0, t.KeepLast)
	if keepFirst+keepLast >= len(coreRunes) {
		return "", fmt.Errorf("transform: keep_first (%d) + keep_last (%d) must be less than core length (%d)", keepFirst, keepLast, len(coreRunes))
	}

	prefix := string(coreRunes[:keepFirst])
	middle := string(coreRunes[keepFirst : len(coreRunes)-keepLast])
	suffix := string(coreRunes[len(coreRunes)-keepLast:])

	var decMiddle string
	var err error
	if s.effectiveAlgorithm(t) == AlgFF31 {
		client, cerr := s.ff31ClientFor(t, recordTweak)
		if cerr != nil {
			return "", cerr
		}
		decMiddle, err = client.Decrypt(middle, nil)
	} else {
		client, cerr := s.ff1ClientFor(t, recordTweak)
		if cerr != nil {
			return "", cerr
		}
		decMiddle, err = client.Decrypt(middle, nil)
	}
	if err != nil {
		return "", fmt.Errorf("transform: %s decrypt: %w", s.effectiveAlgorithm(t), err)
	}
	return reinsertSeparators(prefix+decMiddle+suffix, positions, encoded), nil
}

// ============================================================================
// Batch & Structured JSON Field Transform
// ============================================================================

type BatchItem struct {
	Transformation string `json:"transformation"`
	Value          string `json:"value"`
	Tweak          string `json:"tweak,omitempty"`
}

type BatchResult struct {
	Result string `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (s *Service) BatchEncode(items []BatchItem) []BatchResult {
	out := make([]BatchResult, len(items))
	for i, it := range items {
		res, err := s.EncodeWithTweak(it.Transformation, it.Value, it.Tweak)
		if err != nil {
			out[i] = BatchResult{Error: err.Error()}
		} else {
			out[i] = BatchResult{Result: res}
		}
	}
	return out
}

func (s *Service) BatchDecode(items []BatchItem) []BatchResult {
	out := make([]BatchResult, len(items))
	for i, it := range items {
		res, err := s.DecodeWithTweak(it.Transformation, it.Value, it.Tweak)
		if err != nil {
			out[i] = BatchResult{Error: err.Error()}
		} else {
			out[i] = BatchResult{Result: res}
		}
	}
	return out
}

// TransformJSON transforms specific dot-separated string fields inside a JSON object in-place.
// fieldRules maps dot-path (e.g. "customer.ssn", "payment.card") -> transformation name/ID.
func (s *Service) TransformJSON(doc map[string]interface{}, fieldRules map[string]string, tweak string, decode bool) (map[string]interface{}, error) {
	out := deepCopyMap(doc)
	for path, transName := range fieldRules {
		cleanPath := strings.TrimPrefix(path, "$.")
		parts := strings.Split(cleanPath, ".")
		if err := s.applyJSONPath(out, parts, transName, tweak, decode); err != nil {
			return nil, fmt.Errorf("field %q: %w", path, err)
		}
	}
	return out, nil
}

func (s *Service) applyJSONPath(cur map[string]interface{}, parts []string, transName, tweak string, decode bool) error {
	if len(parts) == 0 {
		return nil
	}
	key := parts[0]
	val, exists := cur[key]
	if !exists {
		return nil
	}
	if len(parts) == 1 {
		str, ok := val.(string)
		if !ok {
			return nil
		}
		var transformed string
		var err error
		if decode {
			transformed, err = s.DecodeWithTweak(transName, str, tweak)
		} else {
			transformed, err = s.EncodeWithTweak(transName, str, tweak)
		}
		if err != nil {
			return err
		}
		cur[key] = transformed
		return nil
	}
	if child, ok := val.(map[string]interface{}); ok {
		return s.applyJSONPath(child, parts[1:], transName, tweak, decode)
	}
	return nil
}

func deepCopyMap(m map[string]interface{}) map[string]interface{} {
	if m == nil {
		return map[string]interface{}{}
	}
	cp := make(map[string]interface{}, len(m))
	for k, v := range m {
		if sub, ok := v.(map[string]interface{}); ok {
			cp[k] = deepCopyMap(sub)
		} else {
			cp[k] = v
		}
	}
	return cp
}

// ============================================================================
// LLM / Free-Text PII Redaction & Re-hydration (AI Privacy Gateway)
// ============================================================================

var (
	reSSN        = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	reCreditCard = regexp.MustCompile(`\b(?:\d{4}[- ]?){3}\d{4}\b`)
	reEmail      = regexp.MustCompile(`\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b`)
	rePhone      = regexp.MustCompile(`\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b`)
	rePIIToken   = regexp.MustCompile(`\[PII:[A-Z]+:(tok_[0-9a-f]+)\]`)
)

type RedactedEntity struct {
	Type  string `json:"type"`
	Token string `json:"token"`
}

type RedactTextResult struct {
	RedactedText string           `json:"redacted_text"`
	Entities     []RedactedEntity `json:"entities"`
}

// RedactText scans free text (e.g., an LLM prompt or support log) for SSNs, Credit Cards,
// Emails, and US Phone numbers, encrypts each finding under the specified KMS key, and
// replaces it with a reversible [PII:<TYPE>:tok_<hex>] placeholder.
func (s *Service) RedactText(keyID, text string, ttlSeconds int) (*RedactTextResult, error) {
	if keyID == "" {
		return nil, errors.New("transform: key_id is required for reversible PII redaction")
	}
	k, err := s.kms.GetKey(keyID)
	if err != nil {
		return nil, fmt.Errorf("transform: key lookup failed: %w", err)
	}

	entities := []RedactedEntity{}
	detectors := []struct {
		label string
		re    *regexp.Regexp
	}{
		{"CARD", reCreditCard},
		{"SSN", reSSN},
		{"EMAIL", reEmail},
		{"PHONE", rePhone},
	}

	result := text
	var firstErr error
	for _, det := range detectors {
		result = det.re.ReplaceAllStringFunc(result, func(match string) string {
			if firstErr != nil {
				return match
			}
			ct, _, encErr := s.kms.Encrypt(k.ID, []byte(match), []byte("pii-redact:"+k.ID))
			if encErr != nil {
				firstErr = encErr
				return match
			}
			tokBytes := make([]byte, 8)
			_, _ = rand.Read(tokBytes)
			tok := "tok_" + hex.EncodeToString(tokBytes)

			var expiresAt *time.Time
			if ttlSeconds > 0 {
				exp := time.Now().UTC().Add(time.Duration(ttlSeconds) * time.Second)
				expiresAt = &exp
			}
			if saveErr := s.store.SaveToken(&models.TokenRecord{
				ID:               uuid.New().String(),
				TransformationID: "pii-redact:" + k.ID,
				Token:            tok,
				Ciphertext:       ct,
				ExpiresAt:        expiresAt,
				CreatedAt:        time.Now().UTC(),
			}); saveErr != nil {
				firstErr = saveErr
				return match
			}
			placeholder := fmt.Sprintf("[PII:%s:%s]", det.label, tok)
			entities = append(entities, RedactedEntity{Type: det.label, Token: placeholder})
			return placeholder
		})
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return &RedactTextResult{
		RedactedText: result,
		Entities:     entities,
	}, nil
}

// RehydrateText replaces [PII:<TYPE>:tok_<hex>] placeholders back with their original values.
func (s *Service) RehydrateText(keyID, text string) (string, error) {
	if keyID == "" {
		return "", errors.New("transform: key_id is required for PII rehydration")
	}
	k, err := s.kms.GetKey(keyID)
	if err != nil {
		return "", fmt.Errorf("transform: key lookup failed: %w", err)
	}

	var firstErr error
	rehydrated := rePIIToken.ReplaceAllStringFunc(text, func(full string) string {
		if firstErr != nil {
			return full
		}
		sub := rePIIToken.FindStringSubmatch(full)
		if len(sub) < 2 {
			return full
		}
		rec, gerr := s.store.GetToken(sub[1])
		if gerr != nil {
			firstErr = gerr
			return full
		}
		if rec.ExpiresAt != nil && time.Now().UTC().After(*rec.ExpiresAt) {
			firstErr = errors.New("transform: redacted PII token has expired")
			return full
		}
		pt, derr := s.kms.Decrypt(k.ID, rec.Ciphertext, []byte("pii-redact:"+k.ID))
		if derr != nil {
			firstErr = derr
			return full
		}
		return string(pt)
	})
	if firstErr != nil {
		return "", firstErr
	}
	return rehydrated, nil
}

func extractCore(input, alphabet string) (string, []int) {
	var core strings.Builder
	var positions []int
	for i, r := range []rune(input) {
		if strings.ContainsRune(alphabet, r) {
			core.WriteRune(r)
			positions = append(positions, i)
		}
	}
	return core.String(), positions
}

func reinsertSeparators(core string, positions []int, original string) string {
	runes := []rune(original)
	coreRunes := []rune(core)
	for i, pos := range positions {
		if i < len(coreRunes) && pos < len(runes) {
			runes[pos] = coreRunes[i]
		}
	}
	return string(runes)
}

func applyMasking(t *models.Transformation, value string) string {
	maskChar := '*'
	if len(t.MaskingChar) > 0 {
		maskChar = []rune(t.MaskingChar)[0]
	}

	if t.Template == "email" {
		if parts := strings.SplitN(value, "@", 2); len(parts) == 2 {
			local := []rune(parts[0])
			for i := 1; i < len(local); i++ {
				local[i] = maskChar
			}
			return string(local) + "@" + parts[1]
		}
	}

	keepFirst := maxInt(0, t.KeepFirst)
	keepLast := t.KeepLast
	if keepLast <= 0 && keepFirst == 0 {
		keepLast = 4
	}
	runes := []rune(value)
	var alnumIdx []int
	for i, r := range runes {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			alnumIdx = append(alnumIdx, i)
		}
	}
	start := keepFirst
	end := len(alnumIdx) - keepLast
	if end < start {
		end = len(alnumIdx)
		start = 0
	}
	for i := start; i < end; i++ {
		runes[alnumIdx[i]] = maskChar
	}
	return string(runes)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
