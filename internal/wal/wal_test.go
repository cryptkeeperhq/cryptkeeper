package wal

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWALAppendReplayAndVerify(t *testing.T) {
	dir := t.TempDir()
	key := DeriveKey([]byte("test-master-key-material"))

	w, err := Open(dir, key)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	lsn1, err := w.Append(OpSecretWrite, "/kv/db-password", "admin", map[string]interface{}{"version": 1})
	if err != nil || lsn1 != 1 {
		t.Fatalf("Append 1 failed: lsn=%d err=%v", lsn1, err)
	}

	lsn2, err := w.Append(OpKeyCreate, "kms/pqc-signing-key", "admin", map[string]interface{}{"algorithm": "ML-DSA-65"})
	if err != nil || lsn2 != 2 {
		t.Fatalf("Append 2 failed: lsn=%d err=%v", lsn2, err)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Re-open to test crash recovery
	w2, err := Open(dir, key)
	if err != nil {
		t.Fatalf("Re-open failed: %v", err)
	}
	defer w2.Close()

	st := w2.Status()
	if st.CurrentLSN != 2 {
		t.Fatalf("expected CurrentLSN=2, got %d", st.CurrentLSN)
	}

	res := w2.Verify()
	if !res.Valid || res.RecordsChecked != 2 {
		t.Fatalf("Verify failed: %+v", res)
	}

	var replayed []Entry
	if err := w2.Replay(1, func(e Entry) error {
		replayed = append(replayed, e)
		return nil
	}); err != nil {
		t.Fatalf("Replay failed: %v", err)
	}
	if len(replayed) != 2 || replayed[0].Op != OpSecretWrite || replayed[1].Op != OpKeyCreate {
		t.Fatalf("unexpected replayed entries: %+v", replayed)
	}
}

func TestWALTamperDetection(t *testing.T) {
	dir := t.TempDir()
	key := DeriveKey([]byte("tamper-test-key"))

	w, err := Open(dir, key)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if _, err := w.Append(OpSecretWrite, "/kv/api-key", "admin", map[string]interface{}{"version": 1}); err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	w.Close()

	// Flip a byte in the segment file
	seg := filepath.Join(dir, "wal-000001.log")
	data, err := os.ReadFile(seg)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	data[len(data)-1] ^= 0xFF
	if err := os.WriteFile(seg, data, 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	if _, err := Open(dir, key); err == nil {
		t.Fatal("expected Open to reject tampered WAL segment, but succeeded")
	}
}
