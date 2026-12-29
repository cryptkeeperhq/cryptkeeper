package handlers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"

	"github.com/cryptkeeperhq/cryptkeeper/internal/crypt"
)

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

// InitShamirHandler splits a 32-byte barrier key into N Shamir shares (threshold M)
// and optionally wraps it under a configured KMS/HSM backend for Auto-Unseal.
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

	masterKey := make([]byte, 32)
	if _, err := rand.Read(masterKey); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	rawShares, err := crypt.SplitSecret(masterKey, req.Shares, req.Threshold)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	hexShares := make([]string, len(rawShares))
	for i, s := range rawShares {
		hexShares[i] = hex.EncodeToString(s)
	}

	vaultSeal.mu.Lock()
	vaultSeal.shamirInitialized = true
	vaultSeal.sharesTotal = req.Shares
	vaultSeal.sharesThreshold = req.Threshold
	vaultSeal.providedShares = nil
	vaultSeal.keyFingerprint = keyFingerprintHex(masterKey)
	vaultSeal.sealed = false
	vaultSeal.autoUnsealBackend = req.AutoUnsealBackend
	vaultSeal.wrappedMasterKey = nil

	if req.AutoUnsealBackend != "" && h.KMS != nil {
		if wrapped, err := h.KMS.WrapWithBackend(req.AutoUnsealBackend, masterKey); err == nil {
			vaultSeal.wrappedMasterKey = wrapped
		}
	}
	vaultSeal.mu.Unlock()

	if h.WAL != nil {
		_, _ = h.WAL.Append("SHAMIR_INIT", "system/barrier", actorFromRequest(r), map[string]interface{}{
			"shares": req.Shares, "threshold": req.Threshold, "auto_unseal": req.AutoUnsealBackend, "fingerprint": vaultSeal.keyFingerprint,
		})
	}

	respondWithJSON(w, map[string]interface{}{
		"shares":              hexShares,
		"shares_total":        req.Shares,
		"shares_threshold":    req.Threshold,
		"key_fingerprint":     vaultSeal.keyFingerprint,
		"auto_unseal_backend": vaultSeal.autoUnsealBackend,
	})
}

func (h *Handler) SealHandler(w http.ResponseWriter, r *http.Request) {
	vaultSeal.mu.Lock()
	vaultSeal.sealed = true
	vaultSeal.providedShares = nil
	vaultSeal.mu.Unlock()

	if h.WAL != nil {
		_, _ = h.WAL.Append("VAULT_SEAL", "system/barrier", actorFromRequest(r), nil)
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
	if req.Share == "" && len(req.Shares) == 0 && vaultSeal.autoUnsealBackend != "" && len(vaultSeal.wrappedMasterKey) > 0 && h.KMS != nil {
		unwrapped, err := h.KMS.UnwrapWithBackend(vaultSeal.autoUnsealBackend, vaultSeal.wrappedMasterKey)
		if err != nil {
			http.Error(w, "Auto-unseal failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		if vaultSeal.keyFingerprint != "" && keyFingerprintHex(unwrapped) != vaultSeal.keyFingerprint {
			http.Error(w, "Auto-unseal key fingerprint mismatch", http.StatusBadRequest)
			return
		}
		vaultSeal.sealed = false
		vaultSeal.providedShares = nil
		if h.WAL != nil {
			_, _ = h.WAL.Append("VAULT_AUTO_UNSEAL", "system/barrier", actorFromRequest(r), map[string]interface{}{"backend": vaultSeal.autoUnsealBackend})
		}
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

	reconstructed, err := crypt.CombineShares(vaultSeal.providedShares)
	if err != nil {
		vaultSeal.providedShares = nil
		http.Error(w, "Failed to combine shares: "+err.Error(), http.StatusBadRequest)
		return
	}
	if vaultSeal.keyFingerprint != "" && keyFingerprintHex(reconstructed) != vaultSeal.keyFingerprint {
		vaultSeal.providedShares = nil
		http.Error(w, "Reconstructed key does not match barrier fingerprint (invalid shares)", http.StatusBadRequest)
		return
	}

	vaultSeal.sealed = false
	vaultSeal.providedShares = nil
	if h.WAL != nil {
		_, _ = h.WAL.Append("VAULT_UNSEAL", "system/barrier", actorFromRequest(r), map[string]interface{}{"threshold": threshold})
	}
	respondWithJSON(w, map[string]interface{}{
		"sealed":          false,
		"shares_provided": threshold,
	})
}
