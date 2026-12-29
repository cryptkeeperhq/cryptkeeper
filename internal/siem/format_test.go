package siem

import (
	"strings"
	"testing"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
)

func TestOCSFAndCEFFormatting(t *testing.T) {
	e := wal.EntrySummary{
		LSN:       42,
		Timestamp: time.Date(2026, 12, 29, 20, 0, 0, 0, time.UTC),
		Op:        "KEY_DESTROY",
		Resource:  "kms/prod-signing-key",
		Actor:     "admin",
		NodeID:    "pod-1",
		Hash:      "abcdef1234567890",
	}

	ocsf := ToOCSF(e)
	if ocsf.ClassUID != 6003 || ocsf.SeverityID != 4 || ocsf.ActivityID != 4 {
		t.Fatalf("unexpected OCSF mapping: %+v", ocsf)
	}
	if ocsf.Unmapped["wal_lsn"] != uint64(42) {
		t.Fatalf("expected wal_lsn=42 in OCSF unmapped, got %+v", ocsf.Unmapped)
	}

	cef := ToCEF(e)
	if !strings.HasPrefix(cef, "CEF:0|CryptKeeper|CryptKeeper|2.0|KEY_DESTROY|KEY_DESTROY|8|") {
		t.Fatalf("unexpected CEF header: %s", cef)
	}
	if !strings.Contains(cef, "suser=admin") || !strings.Contains(cef, "cn1=42") {
		t.Fatalf("missing expected CEF extension fields: %s", cef)
	}
}
