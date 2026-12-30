package wal

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var anchorFileMu sync.Mutex

// ErrTruncationDetected is returned when a WAL verification shows the live chain
// is shorter than or diverges from an externally anchored head.
var ErrTruncationDetected = errors.New("wal: truncation or history rewrite detected")

// AnchorConfig configures external head anchoring to detect tail-truncation attacks.
type AnchorConfig struct {
	FilePath   string
	WebhookURL string
}

// HeadAnchor is an HMAC-authenticated snapshot of the WAL chain tip.
// Storing HeadAnchors outside the primary database (e.g. S3 Object Lock, SIEM,
// or separate volume) lets VerifyWithAnchor detect tail-truncation attacks.
type HeadAnchor struct {
	LSN       uint64    `json:"lsn"`
	Hash      string    `json:"hash"`
	NodeID    string    `json:"node_id,omitempty"`
	Timestamp time.Time `json:"timestamp"`
	HMAC      string    `json:"hmac"`
}

func deriveAnchorKey(walKey []byte) []byte {
	h := sha256.New()
	h.Write([]byte("cryptkeeper:wal-anchor-hmac:v1:"))
	h.Write(walKey)
	return h.Sum(nil)
}

func (w *WAL) signAnchor(lsn uint64, hashHex string, ts time.Time, nodeID string) string {
	mac := hmac.New(sha256.New, w.anchorKey)
	fmt.Fprintf(mac, "%d|%s|%d|%s", lsn, strings.ToLower(hashHex), ts.UTC().UnixNano(), nodeID)
	return hex.EncodeToString(mac.Sum(nil))
}

// SetAnchorConfig configures optional file and webhook external WAL head anchoring.
func (w *WAL) SetAnchorConfig(cfg AnchorConfig) {
	w.mu.Lock()
	w.anchorCfg = cfg
	w.mu.Unlock()
}

// CurrentAnchor returns the signed HeadAnchor for the current WAL head.
func (w *WAL) CurrentAnchor() HeadAnchor {
	st := w.Status()
	ts := time.Now().UTC()
	if st.LastEntryAt != nil {
		ts = st.LastEntryAt.UTC()
	}
	w.mu.Lock()
	nid := w.nodeID
	w.mu.Unlock()
	return HeadAnchor{
		LSN:       st.CurrentLSN,
		Hash:      st.LastHash,
		NodeID:    nid,
		Timestamp: ts,
		HMAC:      w.signAnchor(st.CurrentLSN, st.LastHash, ts, nid),
	}
}

func (w *WAL) emitAnchor(lsn uint64, hashHex string, ts time.Time) {
	w.mu.Lock()
	cfg := w.anchorCfg
	nid := w.nodeID
	w.mu.Unlock()
	w.writeAnchor(cfg, nid, lsn, hashHex, ts)
}

func (w *WAL) emitAnchorLocked(lsn uint64, hashHex string, ts time.Time) {
	w.writeAnchor(w.anchorCfg, w.nodeID, lsn, hashHex, ts)
}

func (w *WAL) writeAnchor(cfg AnchorConfig, nid string, lsn uint64, hashHex string, ts time.Time) {
	if cfg.FilePath == "" && cfg.WebhookURL == "" {
		return
	}
	anchor := HeadAnchor{
		LSN:       lsn,
		Hash:      hashHex,
		NodeID:    nid,
		Timestamp: ts.UTC(),
		HMAC:      w.signAnchor(lsn, hashHex, ts, nid),
	}
	raw, err := json.Marshal(anchor)
	if err != nil {
		return
	}

	if cfg.FilePath != "" {
		anchorFileMu.Lock()
		if dir := filepath.Dir(cfg.FilePath); dir != "" && dir != "." {
			_ = os.MkdirAll(dir, 0o700)
		}
		tmp := cfg.FilePath + ".tmp"
		if os.WriteFile(tmp, append(raw, '\n'), 0o600) == nil {
			_ = os.Rename(tmp, cfg.FilePath)
		}
		anchorFileMu.Unlock()
	}

	if cfg.WebhookURL != "" {
		go func(payload []byte, url, sig string) {
			req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-CryptKeeper-Anchor-HMAC", sig)
			client := &http.Client{Timeout: 5 * time.Second}
			resp, err := client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
		}(raw, cfg.WebhookURL, anchor.HMAC)
	}
}

func (w *WAL) hashAtLSN(targetLSN uint64) (string, bool) {
	w.mu.Lock()
	db := w.db
	w.mu.Unlock()
	if db != nil {
		var row pgWALRow
		if err := db.Model(&row).Column("rec_hash").Where("lsn = ?", int64(targetLSN)).First(); err != nil {
			return "", false
		}
		return hex.EncodeToString(row.RecHash), true
	}
	// Disk WAL fallback: scan segments for targetLSN
	files, err := w.listSegments()
	if err != nil {
		return "", false
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return "", false
		}
		offset := 0
		for offset+headerFixedSize <= len(data) {
			cipherLen := int(uint32(data[offset+4])<<24 | uint32(data[offset+5])<<16 | uint32(data[offset+6])<<8 | uint32(data[offset+7]))
			if offset+headerFixedSize+cipherLen > len(data) {
				return "", false
			}
			body := data[offset+12 : offset+headerFixedSize+cipherLen]
			lsn := uint64(body[0])<<56 | uint64(body[1])<<48 | uint64(body[2])<<40 | uint64(body[3])<<32 |
				uint64(body[4])<<24 | uint64(body[5])<<16 | uint64(body[6])<<8 | uint64(body[7])
			if lsn == targetLSN {
				h := sha256.Sum256(body)
				return hex.EncodeToString(h[:]), true
			}
			offset += headerFixedSize + cipherLen
		}
	}
	return "", false
}

// VerifyWithAnchor runs full WAL cryptographic verification and additionally checks
// against an externally anchored (expectedMinLSN, expectedHash) to detect tail truncation
// or history rewrites. If expectedMinLSN == 0 and AnchorConfig.FilePath is configured,
// the persisted anchor file is automatically checked.
func (w *WAL) VerifyWithAnchor(expectedMinLSN uint64, expectedHash string) VerifyResult {
	res := w.Verify()
	if !res.Valid {
		return res
	}

	if expectedMinLSN == 0 {
		w.mu.Lock()
		anchorPath := w.anchorCfg.FilePath
		w.mu.Unlock()
		if anchorPath != "" {
			if raw, err := os.ReadFile(anchorPath); err == nil {
				var a HeadAnchor
				if json.Unmarshal(raw, &a) == nil && a.LSN > 0 {
					if a.HMAC != "" {
						expectedHMAC := w.signAnchor(a.LSN, a.Hash, a.Timestamp, a.NodeID)
						if !hmac.Equal([]byte(strings.ToLower(a.HMAC)), []byte(strings.ToLower(expectedHMAC))) {
							res.Valid = false
							res.Error = fmt.Sprintf("%v: external anchor file HMAC verification failed (possible anchor tampering)", ErrTruncationDetected)
							return res
						}
					}
					expectedMinLSN = a.LSN
					expectedHash = a.Hash
				}
			}
		}
	}

	if expectedMinLSN == 0 {
		return res
	}

	if res.LastLSN < expectedMinLSN {
		res.Valid = false
		res.Error = fmt.Sprintf("%v: live head LSN #%d is behind anchored LSN #%d", ErrTruncationDetected, res.LastLSN, expectedMinLSN)
		return res
	}

	if strings.TrimSpace(expectedHash) != "" {
		actualHash, ok := w.hashAtLSN(expectedMinLSN)
		if !ok || !strings.EqualFold(actualHash, strings.TrimSpace(expectedHash)) {
			res.Valid = false
			res.Error = fmt.Sprintf("%v: hash mismatch at anchored LSN #%d (expected %s, got %s)", ErrTruncationDetected, expectedMinLSN, expectedHash, actualHash)
			return res
		}
	}

	return res
}
