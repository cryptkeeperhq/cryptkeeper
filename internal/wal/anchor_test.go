package wal

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestWALAnchorPrefixAndTruncationDetection(t *testing.T) {
	dir := t.TempDir()
	anchorFile := filepath.Join(t.TempDir(), "wal-anchor.json")
	key := DeriveKey([]byte("test-wal-anchor-master-key"))

	w, err := Open(dir, key)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer w.Close()
	w.SetAnchorConfig(AnchorConfig{FilePath: anchorFile})

	if _, err := w.Append(OpKeyCreate, "kms/key-1", "admin", nil); err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	if _, err := w.Append(OpKeyRotate, "kms/key-1", "admin", nil); err != nil {
		t.Fatalf("Append 2: %v", err)
	}
	anchorAt2 := w.CurrentAnchor()
	if anchorAt2.LSN != 2 || anchorAt2.Hash == "" || anchorAt2.HMAC == "" {
		t.Fatalf("unexpected anchor at LSN 2: %+v", anchorAt2)
	}

	// Appending LSN 3 must still satisfy prefix anchor at LSN 2
	if _, err := w.Append(OpKeyState, "kms/key-1", "admin", nil); err != nil {
		t.Fatalf("Append 3: %v", err)
	}
	if res := w.VerifyWithAnchor(anchorAt2.LSN, anchorAt2.Hash); !res.Valid {
		t.Fatalf("expected valid prefix verification at LSN 2 after LSN 3 append, got %s", res.Error)
	}

	// Tail truncation detection: anchored LSN 5 > live LSN 3 must fail
	if res := w.VerifyWithAnchor(5, ""); res.Valid || !strings.Contains(res.Error, "truncation") {
		t.Fatalf("expected truncation failure when anchored LSN 5 > live LSN 3, got valid=%v err=%q", res.Valid, res.Error)
	}

	// History rewrite detection: wrong hash at LSN 2 must fail
	if res := w.VerifyWithAnchor(2, "0000000000000000000000000000000000000000000000000000000000000000"); res.Valid || !strings.Contains(res.Error, "hash mismatch") {
		t.Fatalf("expected hash mismatch failure at LSN 2, got valid=%v err=%q", res.Valid, res.Error)
	}
}
