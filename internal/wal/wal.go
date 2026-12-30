package wal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-pg/pg/v10"
)

var (
	walMagic   = [4]byte{'C', 'K', 'W', 'L'}
	crcTable   = crc32.MakeTable(crc32.Castagnoli)
	ErrCorrupt = errors.New("wal: corrupt or tampered record")
	ErrClosed  = errors.New("wal: closed")
)

const (
	defaultMaxSegmentBytes = 16 * 1024 * 1024 // 16 MiB per segment
	headerFixedSize        = 4 + 4 + 4 + 8 + 8 + 32 // magic(4) + len(4) + crc(4) + lsn(8) + ts(8) + prevHash(32) = 60 bytes
)

// Operation types recorded in the WAL.
const (
	OpSecretWrite  = "SECRET_WRITE"
	OpSecretDelete = "SECRET_DELETE"
	OpPathCreate   = "PATH_CREATE"
	OpPolicySave   = "POLICY_SAVE"
	OpKeyCreate    = "KEY_CREATE"
	OpKeyRotate    = "KEY_ROTATE"
	OpKeyState     = "KEY_STATE"
	OpKeyImport    = "KEY_IMPORT"
	OpKeyDestroy   = "KEY_DESTROY"
	OpKMIPOp       = "KMIP_OP"
)

// Entry represents a single logical mutation persisted in the WAL.
type Entry struct {
	LSN       uint64                 `json:"lsn"`
	Timestamp time.Time              `json:"timestamp"`
	Op        string                 `json:"op"`
	Resource  string                 `json:"resource"`
	Actor     string                 `json:"actor"`
	Payload   map[string]interface{} `json:"payload,omitempty"`
}

// EntrySummary is a safe-for-UI summary of a WAL record (no raw secret values).
type EntrySummary struct {
	LSN       uint64    `json:"lsn"`
	Timestamp time.Time `json:"timestamp"`
	Op        string    `json:"op"`
	Resource  string    `json:"resource"`
	Actor     string    `json:"actor"`
	NodeID    string    `json:"node_id,omitempty"`
	Hash      string    `json:"hash"`
}

// Status reports current WAL health and metrics.
type Status struct {
	Enabled      bool           `json:"enabled"`
	Mode         string         `json:"mode,omitempty"`
	Dir          string         `json:"dir"`
	CurrentLSN   uint64         `json:"current_lsn"`
	SegmentCount int            `json:"segment_count"`
	TotalBytes   int64          `json:"total_bytes"`
	LastHash     string         `json:"last_hash"`
	LastEntryAt  *time.Time     `json:"last_entry_at,omitempty"`
	Recent       []EntrySummary `json:"recent"`
}

// VerifyResult reports the outcome of a full cryptographic & hash-chain WAL audit.
type VerifyResult struct {
	Valid          bool      `json:"valid"`
	RecordsChecked uint64    `json:"records_checked"`
	Segments       int       `json:"segments"`
	LastLSN        uint64    `json:"last_lsn"`
	LastHash       string    `json:"last_hash"`
	Error          string    `json:"error,omitempty"`
	VerifiedAt     time.Time `json:"verified_at"`
}

// WAL is an append-only, CRC32-checksummed, AEAD-encrypted, hash-chained Write-Ahead Log.
type WAL struct {
	mu              sync.Mutex
	dir             string
	aead            cipher.AEAD
	maxSegmentBytes int64
	currentFile     *os.File
	currentSegNum   int
	currentSegSize  int64
	lastLSN         uint64
	lastHash        [32]byte
	lastEntryAt     *time.Time
	recent          []EntrySummary
	closed          bool
	db              *pg.DB
	nodeID          string
	onAppend        func(EntrySummary)
	anchorKey       []byte
	anchorCfg       AnchorConfig
}

// SetOnAppend registers an optional callback invoked after every WAL append (e.g. SIEM streaming).
func (w *WAL) SetOnAppend(fn func(EntrySummary)) {
	w.mu.Lock()
	w.onAppend = fn
	w.mu.Unlock()
}

// DeriveKey derives a dedicated 32-byte AES-256-GCM key for the WAL from master key material.
func DeriveKey(masterMaterial []byte) []byte {
	h := sha256.New()
	h.Write([]byte("cryptkeeper:wal:v1:"))
	h.Write(masterMaterial)
	return h.Sum(nil)
}

// Open initializes or recovers an encrypted WAL in dir using a 32-byte AES-256 key.
func Open(dir string, key []byte) (*WAL, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("wal: key must be 32 bytes, got %d", len(key))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("wal: create dir: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("wal: init aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("wal: init gcm: %w", err)
	}

	w := &WAL{
		dir:             dir,
		aead:            aead,
		anchorKey:       deriveAnchorKey(key),
		maxSegmentBytes: defaultMaxSegmentBytes,
		recent:          make([]EntrySummary, 0, 50),
	}

	if err := w.recoverLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *WAL) segmentPath(num int) string {
	return filepath.Join(w.dir, fmt.Sprintf("wal-%06d.log", num))
}

func (w *WAL) listSegments() ([]string, error) {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return nil, err
	}
	var segs []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "wal-") && strings.HasSuffix(e.Name(), ".log") {
			segs = append(segs, filepath.Join(w.dir, e.Name()))
		}
	}
	sort.Strings(segs)
	return segs, nil
}

func (w *WAL) recoverLocked() error {
	segs, err := w.listSegments()
	if err != nil {
		return err
	}

	if len(segs) == 0 {
		w.currentSegNum = 1
		f, err := os.OpenFile(w.segmentPath(1), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		w.currentFile = f
		w.currentSegSize = 0
		return nil
	}

	// Verify and recover state from all existing segments
	var prevHash [32]byte
	var expectedLSN uint64 = 1

	for _, seg := range segs {
		f, err := os.Open(seg)
		if err != nil {
			return err
		}
		err = w.scanSegment(f, &expectedLSN, &prevHash, func(entry Entry, recHash [32]byte) error {
			ts := entry.Timestamp
			w.lastLSN = entry.LSN
			w.lastHash = recHash
			w.lastEntryAt = &ts
			w.pushRecentLocked(EntrySummary{
				LSN:       entry.LSN,
				Timestamp: entry.Timestamp,
				Op:        entry.Op,
				Resource:  entry.Resource,
				Actor:     entry.Actor,
				Hash:      hex.EncodeToString(recHash[:8]),
			})
			return nil
		})
		f.Close()
		if err != nil {
			return fmt.Errorf("wal: recovery failed in %s: %w", filepath.Base(seg), err)
		}
	}

	lastSeg := segs[len(segs)-1]
	var segNum int
	_, _ = fmt.Sscanf(filepath.Base(lastSeg), "wal-%06d.log", &segNum)
	if segNum == 0 {
		segNum = len(segs)
	}
	w.currentSegNum = segNum

	f, err := os.OpenFile(lastSeg, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.currentFile = f
	w.currentSegSize = info.Size()
	return nil
}

func (w *WAL) pushRecentLocked(s EntrySummary) {
	if len(w.recent) >= 50 {
		w.recent = append(w.recent[1:], s)
	} else {
		w.recent = append(w.recent, s)
	}
}

// Append encrypts, hash-chains, checksums, writes, and fsyncs a mutation entry.
// When attached to PostgreSQL (HA mode), it appends atomically to the cluster-wide
// hash-chained WAL table so every replica sees the same global LSN and audit chain.
func (w *WAL) Append(op, resource, actor string, payload map[string]interface{}) (uint64, error) {
	w.mu.Lock()
	db := w.db
	closed := w.closed
	w.mu.Unlock()
	if closed {
		return 0, ErrClosed
	}
	if db != nil {
		return w.appendDB(op, resource, actor, payload)
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return 0, ErrClosed
	}

	if w.currentSegSize >= w.maxSegmentBytes {
		if err := w.rotateSegmentLocked(); err != nil {
			return 0, err
		}
	}

	lsn := w.lastLSN + 1
	now := time.Now().UTC()
	entry := Entry{
		LSN:       lsn,
		Timestamp: now,
		Op:        op,
		Resource:  resource,
		Actor:     actor,
		Payload:   payload,
	}

	plaintext, err := json.Marshal(entry)
	if err != nil {
		return 0, fmt.Errorf("wal: marshal entry: %w", err)
	}

	nonce := make([]byte, w.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return 0, fmt.Errorf("wal: nonce: %w", err)
	}

	// AAD binds the ciphertext to its exact LSN and previous hash in the chain.
	aad := make([]byte, 8+32)
	binary.BigEndian.PutUint64(aad[0:8], lsn)
	copy(aad[8:40], w.lastHash[:])

	sealed := w.aead.Seal(nonce, nonce, plaintext, aad)

	// Build body: LSN(8) | Timestamp(8) | PrevHash(32) | Ciphertext
	body := make([]byte, 8+8+32+len(sealed))
	binary.BigEndian.PutUint64(body[0:8], lsn)
	binary.BigEndian.PutUint64(body[8:16], uint64(now.UnixNano()))
	copy(body[16:48], w.lastHash[:])
	copy(body[48:], sealed)

	checksum := crc32.Checksum(body, crcTable)
	recHash := sha256.Sum256(body)

	// Frame: Magic(4) | CipherLen(4) | CRC32(4) | Body
	frame := make([]byte, 12+len(body))
	copy(frame[0:4], walMagic[:])
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(sealed)))
	binary.BigEndian.PutUint32(frame[8:12], checksum)
	copy(frame[12:], body)

	n, err := w.currentFile.Write(frame)
	if err != nil {
		return 0, fmt.Errorf("wal: write: %w", err)
	}
	if err := w.currentFile.Sync(); err != nil {
		return 0, fmt.Errorf("wal: fsync: %w", err)
	}

	w.currentSegSize += int64(n)
	w.lastLSN = lsn
	w.lastHash = recHash
	w.lastEntryAt = &now
	summary := EntrySummary{
		LSN:       lsn,
		Timestamp: now,
		Op:        op,
		Resource:  resource,
		Actor:     actor,
		Hash:      hex.EncodeToString(recHash[:8]),
	}
	w.pushRecentLocked(summary)
	w.emitAnchorLocked(lsn, hex.EncodeToString(recHash[:]), now)
	cb := w.onAppend
	if cb != nil {
		go cb(summary)
	}

	return lsn, nil
}

func (w *WAL) rotateSegmentLocked() error {
	if w.currentFile != nil {
		if err := w.currentFile.Sync(); err != nil {
			return err
		}
		if err := w.currentFile.Close(); err != nil {
			return err
		}
	}
	w.currentSegNum++
	f, err := os.OpenFile(w.segmentPath(w.currentSegNum), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	w.currentFile = f
	w.currentSegSize = 0
	return nil
}

func (w *WAL) scanSegment(r io.Reader, expectedLSN *uint64, prevHash *[32]byte, fn func(Entry, [32]byte) error) error {
	var hdr [headerFixedSize]byte
	for {
		_, err := io.ReadFull(r, hdr[:])
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: truncated header: %v", ErrCorrupt, err)
		}

		if [4]byte(hdr[0:4]) != walMagic {
			return fmt.Errorf("%w: invalid magic bytes", ErrCorrupt)
		}
		cipherLen := binary.BigEndian.Uint32(hdr[4:8])
		storedCRC := binary.BigEndian.Uint32(hdr[8:12])
		lsn := binary.BigEndian.Uint64(hdr[12:20])
		// ts := binary.BigEndian.Uint64(hdr[20:28])
		var recPrevHash [32]byte
		copy(recPrevHash[:], hdr[28:60])

		if lsn != *expectedLSN {
			return fmt.Errorf("%w: LSN discontinuity: expected %d, got %d", ErrCorrupt, *expectedLSN, lsn)
		}
		if recPrevHash != *prevHash {
			return fmt.Errorf("%w: hash chain broken at LSN %d", ErrCorrupt, lsn)
		}

		sealed := make([]byte, cipherLen)
		if _, err := io.ReadFull(r, sealed); err != nil {
			return fmt.Errorf("%w: truncated payload at LSN %d", ErrCorrupt, lsn)
		}

		// Reconstruct body for CRC32 and SHA-256 verification
		body := make([]byte, 48+len(sealed))
		copy(body[0:48], hdr[12:60])
		copy(body[48:], sealed)

		if crc32.Checksum(body, crcTable) != storedCRC {
			return fmt.Errorf("%w: CRC32 mismatch at LSN %d", ErrCorrupt, lsn)
		}

		nonceSize := w.aead.NonceSize()
		if len(sealed) < nonceSize {
			return fmt.Errorf("%w: ciphertext too short at LSN %d", ErrCorrupt, lsn)
		}

		aad := make([]byte, 8+32)
		binary.BigEndian.PutUint64(aad[0:8], lsn)
		copy(aad[8:40], recPrevHash[:])

		plaintext, err := w.aead.Open(nil, sealed[:nonceSize], sealed[nonceSize:], aad)
		if err != nil {
			return fmt.Errorf("%w: AEAD authentication failed at LSN %d", ErrCorrupt, lsn)
		}

		var entry Entry
		if err := json.Unmarshal(plaintext, &entry); err != nil {
			return fmt.Errorf("%w: unmarshal entry at LSN %d: %v", ErrCorrupt, lsn, err)
		}

		recHash := sha256.Sum256(body)
		*prevHash = recHash
		*expectedLSN = lsn + 1

		if fn != nil {
			if err := fn(entry, recHash); err != nil {
				return err
			}
		}
	}
}

// Verify audits every record across the WAL for CRC32, hash-chain, and AEAD integrity.
func (w *WAL) Verify() VerifyResult {
	w.mu.Lock()
	db := w.db
	w.mu.Unlock()
	if db != nil {
		return w.verifyDB()
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	res := VerifyResult{
		VerifiedAt: time.Now().UTC(),
	}

	segs, err := w.listSegments()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Segments = len(segs)

	var prevHash [32]byte
	var expectedLSN uint64 = 1
	var count uint64

	for _, seg := range segs {
		f, err := os.Open(seg)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		err = w.scanSegment(f, &expectedLSN, &prevHash, func(entry Entry, _ [32]byte) error {
			count++
			res.LastLSN = entry.LSN
			return nil
		})
		f.Close()
		if err != nil {
			res.Error = err.Error()
			return res
		}
	}

	res.Valid = true
	res.RecordsChecked = count
	if count > 0 {
		res.LastHash = hex.EncodeToString(prevHash[:])
	}
	return res
}

// Replay iterates over all decrypted WAL entries with LSN >= fromLSN.
func (w *WAL) Replay(fromLSN uint64, fn func(Entry) error) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	segs, err := w.listSegments()
	if err != nil {
		return err
	}

	var prevHash [32]byte
	var expectedLSN uint64 = 1

	for _, seg := range segs {
		f, err := os.Open(seg)
		if err != nil {
			return err
		}
		err = w.scanSegment(f, &expectedLSN, &prevHash, func(entry Entry, _ [32]byte) error {
			if entry.LSN >= fromLSN {
				return fn(entry)
			}
			return nil
		})
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// Status returns current WAL health, LSN, size, and recent entries.
func (w *WAL) Status() Status {
	w.mu.Lock()
	db := w.db
	w.mu.Unlock()
	if db != nil {
		return w.statusDB()
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	segs, _ := w.listSegments()
	var totalBytes int64
	for _, s := range segs {
		if info, err := os.Stat(s); err == nil {
			totalBytes += info.Size()
		}
	}

	recentCopy := make([]EntrySummary, len(w.recent))
	// Return newest first
	for i := range w.recent {
		recentCopy[len(w.recent)-1-i] = w.recent[i]
	}

	lastHash := ""
	if w.lastLSN > 0 {
		lastHash = hex.EncodeToString(w.lastHash[:])
	}

	return Status{
		Enabled:      true,
		Dir:          w.dir,
		CurrentLSN:   w.lastLSN,
		SegmentCount: len(segs),
		TotalBytes:   totalBytes,
		LastHash:     lastHash,
		LastEntryAt:  w.lastEntryAt,
		Recent:       recentCopy,
	}
}

// Close flushes and closes the active WAL segment file.
func (w *WAL) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.currentFile != nil {
		_ = w.currentFile.Sync()
		return w.currentFile.Close()
	}
	return nil
}
