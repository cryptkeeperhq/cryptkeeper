package handlers

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/cluster"
	"github.com/cryptkeeperhq/cryptkeeper/internal/crypt"
	"github.com/cryptkeeperhq/cryptkeeper/internal/kms"
	"github.com/cryptkeeperhq/cryptkeeper/internal/pki"
	"github.com/go-pg/pg/v10"
)

type sealRecord struct {
	tableName         struct{}  `pg:"system_seal_state"`
	ID                int       `pg:"id,pk"`
	Sealed            bool      `pg:"sealed,notnull"`
	ShamirInitialized bool      `pg:"shamir_initialized,notnull"`
	SharesTotal       int       `pg:"shares_total,notnull"`
	SharesThreshold   int       `pg:"shares_threshold,notnull"`
	KeyFingerprint    string    `pg:"key_fingerprint,notnull"`
	WrappedMasterKey  []byte    `pg:"wrapped_master_key"`
	AutoUnsealBackend string    `pg:"auto_unseal_backend,notnull"`
	AutoUnsealWrapped []byte    `pg:"auto_unseal_wrapped"`
	UpdatedAt         time.Time `pg:"updated_at,notnull"`
}

type sealState struct {
	mu                sync.Mutex
	sealed            bool
	shamirInitialized bool
	sharesTotal       int
	sharesThreshold   int
	providedShares    [][]byte
	keyFingerprint    string
	autoUnsealBackend string
	wrappedMasterKey  []byte
	autoUnsealWrapped []byte
}

var vaultSeal = &sealState{}

type SealRequest struct {
	Share  string   `json:"share,omitempty"`
	Shares []string `json:"shares,omitempty"`
}

func CombineShares(shares [][]byte) ([]byte, error) {
	return crypt.CombineShares(shares)
}

func keyFingerprintHex(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:8])
}

func wrapWithShamirKEK(kek, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, []byte("cryptkeeper:shamir-barrier:v1")), nil
}

func unwrapWithShamirKEK(kek, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("invalid wrapped barrier key")
	}
	return gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], []byte("cryptkeeper:shamir-barrier:v1"))
}

func initSealStore(db *pg.DB, h *Handler) {
	if db == nil {
		return
	}
	_, _ = db.Exec(`
		CREATE TABLE IF NOT EXISTS system_seal_state (
			id                  INT PRIMARY KEY,
			sealed              BOOLEAN NOT NULL DEFAULT FALSE,
			shamir_initialized  BOOLEAN NOT NULL DEFAULT FALSE,
			shares_total        INT NOT NULL DEFAULT 0,
			shares_threshold    INT NOT NULL DEFAULT 0,
			key_fingerprint     TEXT NOT NULL DEFAULT '',
			wrapped_master_key  BYTEA,
			auto_unseal_backend TEXT NOT NULL DEFAULT '',
			auto_unseal_wrapped BYTEA,
			updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)
	`)
	var rec sealRecord
	if err := db.Model(&rec).Where("id = ?", 1).First(); err == nil {
		vaultSeal.mu.Lock()
		vaultSeal.sealed = rec.Sealed
		vaultSeal.shamirInitialized = rec.ShamirInitialized
		vaultSeal.sharesTotal = rec.SharesTotal
		vaultSeal.sharesThreshold = rec.SharesThreshold
		vaultSeal.keyFingerprint = rec.KeyFingerprint
		vaultSeal.wrappedMasterKey = rec.WrappedMasterKey
		vaultSeal.autoUnsealBackend = rec.AutoUnsealBackend
		vaultSeal.autoUnsealWrapped = rec.AutoUnsealWrapped
		vaultSeal.mu.Unlock()
		if rec.Sealed && h != nil {
			h.applyLocalSeal()
		}
	}
}

func persistSealState(db *pg.DB) {
	if db == nil {
		return
	}
	rec := &sealRecord{
		ID:                1,
		Sealed:            vaultSeal.sealed,
		ShamirInitialized: vaultSeal.shamirInitialized,
		SharesTotal:       vaultSeal.sharesTotal,
		SharesThreshold:   vaultSeal.sharesThreshold,
		KeyFingerprint:    vaultSeal.keyFingerprint,
		WrappedMasterKey:  vaultSeal.wrappedMasterKey,
		AutoUnsealBackend: vaultSeal.autoUnsealBackend,
		AutoUnsealWrapped: vaultSeal.autoUnsealWrapped,
		UpdatedAt:         time.Now().UTC(),
	}
	_, _ = db.Model(rec).
		OnConflict("(id) DO UPDATE").
		Set("sealed = EXCLUDED.sealed, shamir_initialized = EXCLUDED.shamir_initialized, shares_total = EXCLUDED.shares_total, shares_threshold = EXCLUDED.shares_threshold, key_fingerprint = EXCLUDED.key_fingerprint, wrapped_master_key = EXCLUDED.wrapped_master_key, auto_unseal_backend = EXCLUDED.auto_unseal_backend, auto_unseal_wrapped = EXCLUDED.auto_unseal_wrapped, updated_at = EXCLUDED.updated_at").
		Insert()
}

// IsSealed returns true when the CryptKeeper barrier has been sealed.
func (h *Handler) IsSealed() bool {
	vaultSeal.mu.Lock()
	s := vaultSeal.sealed
	vaultSeal.mu.Unlock()
	if s {
		return true
	}
	if h != nil && h.KMS != nil && h.KMS.IsSealed() {
		return true
	}
	return false
}

func (h *Handler) applyLocalSeal() {
	if h == nil {
		return
	}
	if h.KMS != nil {
		h.KMS.Seal()
	}
	if h.PKI != nil {
		h.PKI.Seal()
	}
	if t, ok := h.CryptoOps.(*crypt.Tink); ok {
		t.Seal()
	}
	for i := range h.masterMaterial {
		h.masterMaterial[i] = 0
	}
	h.masterMaterial = nil
}

func (h *Handler) applyLocalUnseal(masterMaterial []byte) error {
	if h == nil {
		return nil
	}
	if len(masterMaterial) > 0 {
		h.masterMaterial = make([]byte, len(masterMaterial))
		copy(h.masterMaterial, masterMaterial)
		if h.KMS != nil {
			if err := h.KMS.Unseal(kms.DeriveBarrierKey(masterMaterial)); err != nil {
				return err
			}
		}
		if h.PKI != nil {
			if err := h.PKI.Unseal(pki.DerivePKIBarrierKey(masterMaterial)); err != nil {
				return err
			}
		}
		if t, ok := h.CryptoOps.(*crypt.Tink); ok {
			if err := t.UnsealFromKeyset(masterMaterial); err != nil {
				return err
			}
		}
	}
	return nil
}

// RequireUnsealed rejects all cryptographic, secret, PKI, and KMIP operations
// with HTTP 503 Service Unavailable whenever the server is sealed.
func (h *Handler) RequireUnsealed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.IsSealed() {
			http.Error(w, "CryptKeeper is sealed; unseal with M-of-N Shamir shares before accessing secrets or keys", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) SealStatusHandler(w http.ResponseWriter, r *http.Request) {
	vaultSeal.mu.Lock()
	defer vaultSeal.mu.Unlock()

	respondWithJSON(w, map[string]interface{}{
		"status":              vaultSeal.sealed,
		"sealed":              vaultSeal.sealed,
		"shamir_initialized":  vaultSeal.shamirInitialized,
		"shares_total":        vaultSeal.sharesTotal,
		"shares_threshold":    vaultSeal.sharesThreshold,
		"shares_provided":     len(vaultSeal.providedShares),
		"key_fingerprint":     vaultSeal.keyFingerprint,
		"auto_unseal_backend": vaultSeal.autoUnsealBackend,
	})
}

// InitShamirHandler splits a 32-byte Shamir KEK into N shares (threshold M) that
// cryptographically wraps the real CryptKeeper barrier key material.
func (h *Handler) InitShamirHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Shares            int    `json:"shares"`
		Threshold         int    `json:"threshold"`
		AutoUnsealBackend string `json:"auto_unseal_backend,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Shares == 0 {
		req.Shares = 5
	}
	if req.Threshold == 0 {
		req.Threshold = 3
	}

	shamirKEK := make([]byte, 32)
	if _, err := rand.Read(shamirKEK); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	rawShares, err := crypt.SplitSecret(shamirKEK, req.Shares, req.Threshold)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	hexShares := make([]string, len(rawShares))
	for i, s := range rawShares {
		hexShares[i] = hex.EncodeToString(s)
	}

	vaultSeal.mu.Lock()
	if vaultSeal.shamirInitialized {
		vaultSeal.mu.Unlock()
		http.Error(w, "Shamir barrier is already initialized; unseal with existing shares rather than re-initializing", http.StatusConflict)
		return
	}
	barrierMat := make([]byte, len(h.masterMaterial))
	copy(barrierMat, h.masterMaterial)
	vaultSeal.mu.Unlock()

	// Cryptographically wrap the active barrier master material under the Shamir KEK.
	// In Zero-Disk-Key mode, no master.key exists on disk — generate a fresh Tink master
	// keyset purely in RAM, wrap it under the Shamir KEK, and unseal in memory.
	if len(barrierMat) == 0 {
		genMat, genErr := crypt.GenerateMasterKeysetBytes()
		if genErr != nil {
			http.Error(w, "failed to generate in-memory barrier keyset: "+genErr.Error(), http.StatusInternalServerError)
			return
		}
		barrierMat = genMat
	}
	wrappedMaster, err := wrapWithShamirKEK(shamirKEK, barrierMat)
	if err != nil {
		http.Error(w, "failed to wrap barrier key: "+err.Error(), http.StatusInternalServerError)
		return
	}
	vaultSeal.mu.Lock()
	if err := h.applyLocalUnseal(barrierMat); err != nil {
		vaultSeal.mu.Unlock()
		http.Error(w, "failed to initialize in-memory barrier: "+err.Error(), http.StatusInternalServerError)
		return
	}

	vaultSeal.shamirInitialized = true
	vaultSeal.sharesTotal = req.Shares
	vaultSeal.sharesThreshold = req.Threshold
	vaultSeal.providedShares = nil
	vaultSeal.keyFingerprint = keyFingerprintHex(shamirKEK)
	vaultSeal.sealed = false
	vaultSeal.wrappedMasterKey = wrappedMaster
	vaultSeal.autoUnsealBackend = req.AutoUnsealBackend
	vaultSeal.autoUnsealWrapped = nil

	if req.AutoUnsealBackend != "" && h.KMS != nil {
		if wrapped, err := h.KMS.WrapWithBackend(req.AutoUnsealBackend, shamirKEK); err == nil {
			vaultSeal.autoUnsealWrapped = wrapped
		}
	}
	persistSealState(h.DB)
	fp := vaultSeal.keyFingerprint
	autoBackend := vaultSeal.autoUnsealBackend
	vaultSeal.mu.Unlock()

	h.recordWAL("SHAMIR_INIT", "system/barrier", actorFromRequest(r), map[string]interface{}{
		"shares": req.Shares, "threshold": req.Threshold, "auto_unseal": autoBackend, "fingerprint": fp,
	})

	respondWithJSON(w, map[string]interface{}{
		"shares":              hexShares,
		"shares_total":        req.Shares,
		"shares_threshold":    req.Threshold,
		"key_fingerprint":     fp,
		"auto_unseal_backend": autoBackend,
	})
}

// tryAutoUnseal attempts to unseal a sealed node automatically at startup using
// a configured Cloud KMS / HSM auto-unseal backend (zero disk master.key required).
func (h *Handler) tryAutoUnseal() bool {
	vaultSeal.mu.Lock()
	defer vaultSeal.mu.Unlock()
	if !vaultSeal.sealed || vaultSeal.autoUnsealBackend == "" || len(vaultSeal.autoUnsealWrapped) == 0 || len(vaultSeal.wrappedMasterKey) == 0 || h.KMS == nil {
		return false
	}
	unwrappedKEK, err := h.KMS.UnwrapWithBackend(vaultSeal.autoUnsealBackend, vaultSeal.autoUnsealWrapped)
	if err != nil {
		return false
	}
	if vaultSeal.keyFingerprint != "" && keyFingerprintHex(unwrappedKEK) != vaultSeal.keyFingerprint {
		return false
	}
	masterMat, err := unwrapWithShamirKEK(unwrappedKEK, vaultSeal.wrappedMasterKey)
	if err != nil {
		return false
	}
	if err := h.applyLocalUnseal(masterMat); err != nil {
		return false
	}
	vaultSeal.sealed = false
	vaultSeal.providedShares = nil
	persistSealState(h.DB)
	return true
}

func (h *Handler) SealHandler(w http.ResponseWriter, r *http.Request) {
	h.recordWAL("VAULT_SEAL", "system/barrier", actorFromRequest(r), nil)

	vaultSeal.mu.Lock()
	vaultSeal.sealed = true
	vaultSeal.providedShares = nil
	persistSealState(h.DB)
	vaultSeal.mu.Unlock()

	h.applyLocalSeal()
	if h.Cluster != nil {
		_ = h.Cluster.Broadcast(cluster.Event{Type: "vault_sealed", Resource: actorFromRequest(r)})
	}

	respondWithJSON(w, map[string]interface{}{
		"sealed": true,
	})
}

func (h *Handler) UnsealHandler(w http.ResponseWriter, r *http.Request) {
	var req SealRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	vaultSeal.mu.Lock()
	defer vaultSeal.mu.Unlock()

	// Support auto-unseal if no shares passed and auto-unseal backend is configured
	if req.Share == "" && len(req.Shares) == 0 && vaultSeal.autoUnsealBackend != "" && len(vaultSeal.autoUnsealWrapped) > 0 && h.KMS != nil {
		unwrappedKEK, err := h.KMS.UnwrapWithBackend(vaultSeal.autoUnsealBackend, vaultSeal.autoUnsealWrapped)
		if err != nil {
			http.Error(w, "Auto-unseal failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		if vaultSeal.keyFingerprint != "" && keyFingerprintHex(unwrappedKEK) != vaultSeal.keyFingerprint {
			http.Error(w, "Auto-unseal key fingerprint mismatch", http.StatusBadRequest)
			return
		}
		if len(vaultSeal.wrappedMasterKey) > 0 {
			masterMat, err := unwrapWithShamirKEK(unwrappedKEK, vaultSeal.wrappedMasterKey)
			if err != nil {
				http.Error(w, "Auto-unseal barrier unwrap failed: "+err.Error(), http.StatusBadRequest)
				return
			}
			if err := h.applyLocalUnseal(masterMat); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		vaultSeal.sealed = false
		vaultSeal.providedShares = nil
		persistSealState(h.DB)
		h.recordWAL("VAULT_AUTO_UNSEAL", "system/barrier", actorFromRequest(r), map[string]interface{}{"backend": vaultSeal.autoUnsealBackend})
		respondWithJSON(w, map[string]interface{}{
			"sealed":      false,
			"auto_unseal": vaultSeal.autoUnsealBackend,
		})
		return
	}

	incoming := req.Shares
	if req.Share != "" {
		incoming = append(incoming, req.Share)
	}
	for _, s := range incoming {
		raw, err := hex.DecodeString(s)
		if err != nil {
			http.Error(w, "Invalid hex share: "+err.Error(), http.StatusBadRequest)
			return
		}
		vaultSeal.providedShares = append(vaultSeal.providedShares, raw)
	}

	threshold := vaultSeal.sharesThreshold
	if threshold < 2 {
		threshold = 2
	}
	if len(vaultSeal.providedShares) < threshold {
		respondWithJSON(w, map[string]interface{}{
			"sealed":           true,
			"shares_provided":  len(vaultSeal.providedShares),
			"shares_threshold": threshold,
		})
		return
	}

	reconstructedKEK, err := crypt.CombineShares(vaultSeal.providedShares)
	if err != nil {
		vaultSeal.providedShares = nil
		http.Error(w, "Failed to combine Shamir shares: "+err.Error(), http.StatusBadRequest)
		return
	}
	if vaultSeal.keyFingerprint != "" && keyFingerprintHex(reconstructedKEK) != vaultSeal.keyFingerprint {
		vaultSeal.providedShares = nil
		http.Error(w, "Shamir share verification failed: key fingerprint mismatch", http.StatusForbidden)
		return
	}

	if len(vaultSeal.wrappedMasterKey) > 0 {
		masterMat, err := unwrapWithShamirKEK(reconstructedKEK, vaultSeal.wrappedMasterKey)
		if err != nil {
			vaultSeal.providedShares = nil
			http.Error(w, "Shamir barrier unwrap failed: "+err.Error(), http.StatusForbidden)
			return
		}
		if err := h.applyLocalUnseal(masterMat); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}

	vaultSeal.sealed = false
	vaultSeal.providedShares = nil
	persistSealState(h.DB)
	h.recordWAL("VAULT_UNSEAL", "system/barrier", actorFromRequest(r), map[string]interface{}{"threshold": threshold})
	respondWithJSON(w, map[string]interface{}{
		"sealed":           false,
		"shares_provided":  threshold,
		"shares_threshold": threshold,
	})
}
