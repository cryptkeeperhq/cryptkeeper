package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialStoreAndSessionPrecedence(t *testing.T) {
	tmp := t.TempDir()
	credFile := filepath.Join(tmp, "credentials.json")
	t.Setenv("CRYPTKEEPER_CREDENTIALS_FILE", credFile)
	t.Setenv("CRYPTKEEPER_URL", "")
	t.Setenv("CRYPTKEEPER_TOKEN", "")
	t.Setenv("CRYPTKEEPER_PROFILE", "")

	store, err := loadCredentialStore()
	if err != nil {
		t.Fatalf("loadCredentialStore on missing file: %v", err)
	}
	store.ActiveProfile = "prod"
	store.Profiles["prod"] = ProfileCredentials{
		URL:        "https://ck.corp.internal",
		Token:      "ck_live_secret_token_1234",
		Username:   "admin",
		AuthMethod: "token",
	}
	if err := saveCredentialStore(store); err != nil {
		t.Fatalf("saveCredentialStore: %v", err)
	}

	// Verify 0600 permissions on credentials file
	info, err := os.Stat(credFile)
	if err != nil {
		t.Fatalf("stat credentials: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected credentials mode 0600, got %o", info.Mode().Perm())
	}

	// Saved profile resolves cleanly
	u, tok, _, _ := resolvedSession()
	if u != "https://ck.corp.internal" || tok != "ck_live_secret_token_1234" {
		t.Fatalf("unexpected resolved session: url=%q tok=%q", u, tok)
	}

	// Env vars override saved profile
	t.Setenv("CRYPTKEEPER_URL", "http://cryptkeeper.local/")
	t.Setenv("CRYPTKEEPER_TOKEN", "env_override_token")
	u, tok, _, _ = resolvedSession()
	if u != "http://cryptkeeper.local" || tok != "env_override_token" {
		t.Fatalf("expected env override, got url=%q tok=%q", u, tok)
	}

	if got := maskToken("ck_live_secret_token_1234"); got != "ck_liv...1234" {
		t.Fatalf("unexpected maskToken: %q", got)
	}
}
