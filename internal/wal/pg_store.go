package wal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"time"

	"github.com/go-pg/pg/v10"
)

const pgWALAdvisoryLockKey int64 = 88421901

type pgWALRow struct {
	tableName  struct{} `pg:"wal_records"`
	LSN        int64    `pg:"lsn,pk"`
	TsNano     int64    `pg:"ts_nano,notnull"`
	Op         string   `pg:"op,notnull"`
	Resource   string   `pg:"resource,notnull"`
	Actor      string   `pg:"actor,notnull"`
	NodeID     string   `pg:"node_id,notnull"`
	PrevHash   []byte   `pg:"prev_hash,notnull"`
	RecHash    []byte   `pg:"rec_hash,notnull"`
	CRC32      int64    `pg:"crc32,notnull"`
	Ciphertext []byte   `pg:"ciphertext,notnull"`
}

// AttachDB upgrades this WAL to a cluster-wide, linearizable, hash-chained
// PostgreSQL WAL backed by advisory-lock-serialized transactions. Every HA
// replica shares a single global monotonic LSN and cryptographic audit chain.
func (w *WAL) AttachDB(db *pg.DB, nodeID string) error {
	if db == nil {
		return nil
	}
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS wal_records (
			lsn        BIGINT PRIMARY KEY,
			ts_nano    BIGINT NOT NULL,
			op         TEXT NOT NULL,
			resource   TEXT NOT NULL,
			actor      TEXT NOT NULL,
			node_id    TEXT NOT NULL DEFAULT '',
			prev_hash  BYTEA NOT NULL,
			rec_hash   BYTEA NOT NULL,
			crc32      BIGINT NOT NULL,
			ciphertext BYTEA NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_wal_records_ts ON wal_records (ts_nano DESC);
	`)
	if err != nil {
		return fmt.Errorf("wal: init wal_records table: %w", err)
	}

	w.mu.Lock()
	w.db = db
	w.nodeID = nodeID
	w.mu.Unlock()
	return nil
}

func (w *WAL) appendDB(op, resource, actor string, payload map[string]interface{}) (uint64, error) {
	tx, err := w.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("wal: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Serialize all cluster-wide WAL appends across every replica so the global
	// LSN and SHA-256 hash chain are strictly linearizable with zero forks.
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(?)`, pgWALAdvisoryLockKey); err != nil {
		return 0, fmt.Errorf("wal: advisory lock: %w", err)
	}

	var prevRow pgWALRow
	var prevHash [32]byte
	var lastLSN uint64

	err = tx.Model(&prevRow).Order("lsn DESC").Limit(1).Select()
	if err == nil {
		lastLSN = uint64(prevRow.LSN)
		copy(prevHash[:], prevRow.RecHash)
	} else if err != pg.ErrNoRows {
		return 0, fmt.Errorf("wal: read chain head: %w", err)
	}

	lsn := lastLSN + 1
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

	aad := make([]byte, 8+32)
	binary.BigEndian.PutUint64(aad[0:8], lsn)
	copy(aad[8:40], prevHash[:])

	sealed := w.aead.Seal(nonce, nonce, plaintext, aad)

	body := make([]byte, 8+8+32+len(sealed))
	binary.BigEndian.PutUint64(body[0:8], lsn)
	binary.BigEndian.PutUint64(body[8:16], uint64(now.UnixNano()))
	copy(body[16:48], prevHash[:])
	copy(body[48:], sealed)

	checksum := crc32.Checksum(body, crcTable)
	recHash := sha256.Sum256(body)

	row := &pgWALRow{
		LSN:        int64(lsn),
		TsNano:     now.UnixNano(),
		Op:         op,
		Resource:   resource,
		Actor:      actor,
		NodeID:     w.nodeID,
		PrevHash:   prevHash[:],
		RecHash:    recHash[:],
		CRC32:      int64(checksum),
		Ciphertext: sealed,
	}

	if _, err := tx.Model(row).Insert(); err != nil {
		return 0, fmt.Errorf("wal: insert record: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("wal: commit tx: %w", err)
	}

	w.emitAnchor(lsn, hex.EncodeToString(recHash[:]), now)

	w.mu.Lock()
	cb := w.onAppend
	w.mu.Unlock()
	if cb != nil {
		cb(EntrySummary{
			LSN:       lsn,
			Timestamp: now,
			Op:        op,
			Resource:  resource,
			Actor:     actor,
			NodeID:    w.nodeID,
			Hash:      hex.EncodeToString(recHash[:8]),
		})
	}

	return lsn, nil
}

func (w *WAL) statusDB() Status {
	var agg struct {
		MaxLSN     int64 `pg:"max_lsn"`
		TotalBytes int64 `pg:"total_bytes"`
	}
	_, _ = w.db.QueryOne(&agg, `
		SELECT COALESCE(MAX(lsn), 0) AS max_lsn,
		       COALESCE(SUM(octet_length(ciphertext) + 60), 0) AS total_bytes
		FROM wal_records
	`)

	var rows []pgWALRow
	_ = w.db.Model(&rows).
		Column("lsn", "ts_nano", "op", "resource", "actor", "node_id", "rec_hash").
		Order("lsn DESC").
		Limit(200).
		Select()

	recent := make([]EntrySummary, 0, len(rows))
	var lastHash string
	var lastEntryAt *time.Time

	for i, r := range rows {
		ts := time.Unix(0, r.TsNano).UTC()
		if i == 0 {
			lastHash = hex.EncodeToString(r.RecHash)
			tCopy := ts
			lastEntryAt = &tCopy
		}
		hShort := hex.EncodeToString(r.RecHash)
		if len(r.RecHash) >= 8 {
			hShort = hex.EncodeToString(r.RecHash[:8])
		}
		recent = append(recent, EntrySummary{
			LSN:       uint64(r.LSN),
			Timestamp: ts,
			Op:        r.Op,
			Resource:  r.Resource,
			Actor:     r.Actor,
			NodeID:    r.NodeID,
			Hash:      hShort,
		})
	}

	segCount := 0
	if agg.MaxLSN > 0 {
		segCount = 1
	}

	return Status{
		Enabled:      true,
		Mode:         "cluster-postgres",
		Dir:          "postgresql://wal_records",
		CurrentLSN:   uint64(agg.MaxLSN),
		SegmentCount: segCount,
		TotalBytes:   agg.TotalBytes,
		LastHash:     lastHash,
		LastEntryAt:  lastEntryAt,
		Recent:       recent,
	}
}

func (w *WAL) verifyDB() VerifyResult {
	res := VerifyResult{
		VerifiedAt: time.Now().UTC(),
		Segments:   1,
	}

	var rows []pgWALRow
	if err := w.db.Model(&rows).Order("lsn ASC").Select(); err != nil {
		res.Error = fmt.Sprintf("wal: query records: %v", err)
		return res
	}

	var prevHash [32]byte
	var expectedLSN uint64 = 1
	var count uint64
	nonceSize := w.aead.NonceSize()

	for _, r := range rows {
		lsn := uint64(r.LSN)
		if lsn != expectedLSN {
			res.Error = fmt.Sprintf("%v: LSN discontinuity: expected %d, got %d", ErrCorrupt, expectedLSN, lsn)
			return res
		}
		if len(r.PrevHash) != 32 || !bytes.Equal(r.PrevHash, prevHash[:]) {
			res.Error = fmt.Sprintf("%v: hash chain broken at LSN %d", ErrCorrupt, lsn)
			return res
		}
		if len(r.Ciphertext) < nonceSize {
			res.Error = fmt.Sprintf("%v: ciphertext too short at LSN %d", ErrCorrupt, lsn)
			return res
		}

		body := make([]byte, 8+8+32+len(r.Ciphertext))
		binary.BigEndian.PutUint64(body[0:8], lsn)
		binary.BigEndian.PutUint64(body[8:16], uint64(r.TsNano))
		copy(body[16:48], r.PrevHash)
		copy(body[48:], r.Ciphertext)

		if int64(crc32.Checksum(body, crcTable)) != r.CRC32 {
			res.Error = fmt.Sprintf("%v: CRC32 mismatch at LSN %d", ErrCorrupt, lsn)
			return res
		}

		aad := make([]byte, 8+32)
		binary.BigEndian.PutUint64(aad[0:8], lsn)
		copy(aad[8:40], r.PrevHash)

		if _, err := w.aead.Open(nil, r.Ciphertext[:nonceSize], r.Ciphertext[nonceSize:], aad); err != nil {
			res.Error = fmt.Sprintf("%v: AEAD authentication failed at LSN %d", ErrCorrupt, lsn)
			return res
		}

		recHash := sha256.Sum256(body)
		if !bytes.Equal(recHash[:], r.RecHash) {
			res.Error = fmt.Sprintf("%v: SHA-256 digest mismatch at LSN %d", ErrCorrupt, lsn)
			return res
		}

		prevHash = recHash
		expectedLSN = lsn + 1
		count++
		res.LastLSN = lsn
	}

	res.Valid = true
	res.RecordsChecked = count
	if count > 0 {
		res.LastHash = hex.EncodeToString(prevHash[:])
	}
	return res
}
