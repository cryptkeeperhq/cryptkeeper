package transform

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
	TypeMasking      = "masking"
	TypeTokenization = "tokenization"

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
}

func BuiltInTemplates() []TemplateSpec {
	return []TemplateSpec{
		{ID: "credit-card", Name: "Credit Card (16-digit)", Alphabet: AlphabetNumeric, Example: "4532-0151-1283-0366", Description: "Preserves dashes/spaces while encrypting or masking digits"},
		{ID: "ssn", Name: "US SSN (9-digit)", Alphabet: AlphabetNumeric, Example: "123-45-6789", Description: "Preserves XXX-XX-XXXX hyphen format"},
		{ID: "numeric", Name: "Numeric ID", Alphabet: AlphabetNumeric, Example: "9876543210", Description: "Format-preserving digits only"},
		{ID: "alphanumeric", Name: "Alphanumeric ID", Alphabet: AlphabetAlphanumeric, Example: "ACCT-9283-XYZ1", Description: "Format-preserving letters & digits, preserves separators"},
		{ID: "email", Name: "Email Address", Alphabet: AlphabetAlphanumeric, Example: "alice@example.com", Description: "Masks or tokenizes email addresses while preserving @domain"},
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

// Service implements HashiCorp Vault-style Transform Engine (FPE, Masking, Tokenization) on top of KMS keys.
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
	Type        string `json:"type"` // fpe, masking, tokenization
	KeyID       string `json:"key_id"`
	Template    string `json:"template"`
	Alphabet    string `json:"alphabet"`
	MaskingChar string `json:"masking_char"`
	KeepLast    int    `json:"keep_last"`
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
	if alphabet == "" {
		for _, tpl := range BuiltInTemplates() {
			if tpl.ID == req.Template {
				alphabet = tpl.Alphabet
				break
			}
		}
		if alphabet == "" {
			alphabet = AlphabetAlphanumeric
		}
	}

	var keyName string
	if req.Type == TypeFPE || req.Type == TypeTokenization {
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

	tweakBytes := make([]byte, 7)
	_, _ = rand.Read(tweakBytes)

	t := &models.Transformation{
		ID:          uuid.New().String(),
		TenantID:    req.TenantID,
		Name:        req.Name,
		Type:        req.Type,
		KeyID:       req.KeyID,
		KeyName:     keyName,
		Template:    req.Template,
		Alphabet:    alphabet,
		MaskingChar: req.MaskingChar,
		KeepLast:    req.KeepLast,
		Tweak:       hex.EncodeToString(tweakBytes),
		CreatedBy:   req.CreatedBy,
		CreatedAt:   time.Now().UTC(),
	}

	if s.wal != nil {
		_, _ = s.wal.Append("TRANSFORM_CREATE", "transform/"+t.Name, req.CreatedBy, map[string]interface{}{
			"id": t.ID, "type": t.Type, "template": t.Template, "key_id": t.KeyID,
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

func (s *Service) fpeClientFor(t *models.Transformation) (*ubiqfpe.FF3_1, error) {
	rawMat, _, _, err := s.kms.ExportRawMaterial(t.KeyID)
	if err != nil {
		return nil, err
	}
	// Derive a 32-byte AES-256 FF3-1 key from the KMS key material
	h := sha256.Sum256(append([]byte("cryptkeeper:fpe:ff3-1:"), rawMat...))
	tweak, err := hex.DecodeString(t.Tweak)
	if err != nil || len(tweak) != 7 {
		tweak = make([]byte, 7)
	}
	return ubiqfpe.NewFF3_1(h[:], tweak, len(t.Alphabet), t.Alphabet)
}

// Encode transforms plaintext using FPE (format-preserving), Masking, or Tokenization.
func (s *Service) Encode(transformationIDOrName, value string) (string, error) {
	t, err := s.store.GetTransformation(transformationIDOrName)
	if err != nil {
		return "", err
	}

	switch t.Type {
	case TypeFPE:
		return s.encodeFPE(t, value)
	case TypeMasking:
		return applyMasking(t, value), nil
	case TypeTokenization:
		ct, _, err := s.kms.Encrypt(t.KeyID, []byte(value), []byte("transform:"+t.ID))
		if err != nil {
			return "", err
		}
		tokBytes := make([]byte, 12)
		_, _ = rand.Read(tokBytes)
		tok := "tok_" + hex.EncodeToString(tokBytes)
		if err := s.store.SaveToken(&models.TokenRecord{
			ID:               uuid.New().String(),
			TransformationID: t.ID,
			Token:            tok,
			Ciphertext:       ct,
			CreatedAt:        time.Now().UTC(),
		}); err != nil {
			return "", err
		}
		return tok, nil
	default:
		return "", fmt.Errorf("transform: unsupported type %q", t.Type)
	}
}

// Decode reverses FPE or Tokenization back to the original plaintext.
func (s *Service) Decode(transformationIDOrName, encodedValue string) (string, error) {
	t, err := s.store.GetTransformation(transformationIDOrName)
	if err != nil {
		return "", err
	}

	switch t.Type {
	case TypeFPE:
		return s.decodeFPE(t, encodedValue)
	case TypeMasking:
		return "", errors.New("transform: masking is one-way and cannot be decoded")
	case TypeTokenization:
		rec, err := s.store.GetToken(encodedValue)
		if err != nil {
			return "", err
		}
		pt, err := s.kms.Decrypt(t.KeyID, rec.Ciphertext, []byte("transform:"+t.ID))
		if err != nil {
			return "", err
		}
		return string(pt), nil
	default:
		return "", fmt.Errorf("transform: unsupported type %q", t.Type)
	}
}

// encodeFPE strips non-alphabet separators (like dashes in 4532-0151-1283-0366),
// encrypts the core characters with FF3-1, and re-inserts separators at their exact positions!
func (s *Service) encodeFPE(t *models.Transformation, value string) (string, error) {
	client, err := s.fpeClientFor(t)
	if err != nil {
		return "", err
	}
	core, positions := extractCore(value, t.Alphabet)
	if len(core) < 4 {
		return "", fmt.Errorf("transform: FF3-1 requires at least 4 alphabet characters (got %d)", len(core))
	}
	encCore, err := client.Encrypt(core, nil)
	if err != nil {
		return "", fmt.Errorf("transform: FF3-1 encrypt: %w", err)
	}
	return reinsertSeparators(encCore, positions, value), nil
}

func (s *Service) decodeFPE(t *models.Transformation, encoded string) (string, error) {
	client, err := s.fpeClientFor(t)
	if err != nil {
		return "", err
	}
	core, positions := extractCore(encoded, t.Alphabet)
	if len(core) < 4 {
		return "", fmt.Errorf("transform: FF3-1 requires at least 4 alphabet characters (got %d)", len(core))
	}
	decCore, err := client.Decrypt(core, nil)
	if err != nil {
		return "", fmt.Errorf("transform: FF3-1 decrypt: %w", err)
	}
	return reinsertSeparators(decCore, positions, encoded), nil
}

func extractCore(input, alphabet string) (string, []int) {
	var core strings.Builder
	var positions []int
	for i, r := range input {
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

	keepLast := t.KeepLast
	if keepLast <= 0 {
		keepLast = 4
	}
	runes := []rune(value)
	var alnumIdx []int
	for i, r := range runes {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			alnumIdx = append(alnumIdx, i)
		}
	}
	maskCount := len(alnumIdx) - keepLast
	if maskCount < 0 {
		maskCount = len(alnumIdx)
	}
	for i := 0; i < maskCount; i++ {
		runes[alnumIdx[i]] = maskChar
	}
	return string(runes)
}
