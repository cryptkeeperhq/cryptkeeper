package handlers

import (
	"testing"
	"time"
)

func TestGovernancePolicyValidation(t *testing.T) {
	pm := NewPolicyManager(nil)

	// Default policy allows everything and uses 24h session TTL
	if err := pm.ValidateKeyCreation("AES-256-GCM", nil); err != nil {
		t.Fatalf("default policy rejected AES-256-GCM: %v", err)
	}
	if pm.SessionDuration() != 24*time.Hour {
		t.Fatalf("expected 24h default session, got %v", pm.SessionDuration())
	}

	// Enforce PQC-only + max 90d cert TTL + required tags + 8h session
	err := pm.Set(GovernancePolicy{
		RequirePQCOnly:  true,
		MaxCertTTLDays:  90,
		RequiredTags:    []string{"owner", "app"},
		SessionTTLHours: 8,
	}, "admin")
	if err != nil {
		t.Fatalf("Set policy: %v", err)
	}

	if err := pm.ValidateKeyCreation("AES-256-GCM", map[string]string{"owner": "sec", "app": "pay"}); err == nil {
		t.Fatalf("expected AES-256-GCM to be blocked by PQC-only policy")
	}
	if err := pm.ValidateKeyCreation("ML-KEM-768", map[string]string{"owner": "sec"}); err == nil {
		t.Fatalf("expected missing required tag 'app' to be rejected")
	}
	if err := pm.ValidateKeyCreation("ML-KEM-768", map[string]string{"owner": "sec", "app": "pay"}); err != nil {
		t.Fatalf("expected valid PQC key with tags to pass, got %v", err)
	}

	if err := pm.ValidateCertIssuance(365, map[string]string{"owner": "sec", "app": "pay"}); err == nil {
		t.Fatalf("expected 365d cert to exceed 90d max TTL")
	}
	if err := pm.ValidateCertIssuance(30, map[string]string{"owner": "sec", "app": "pay"}); err != nil {
		t.Fatalf("expected 30d cert with tags to pass, got %v", err)
	}

	if pm.SessionDuration() != 8*time.Hour {
		t.Fatalf("expected 8h session TTL, got %v", pm.SessionDuration())
	}

	// Algorithm allowlist check
	_ = pm.Set(GovernancePolicy{
		AllowedKeyAlgorithms: []string{"AES-256-GCM", "ECDSA-P384"},
	}, "admin")
	if err := pm.ValidateKeyCreation("RSA-2048", nil); err == nil {
		t.Fatalf("expected RSA-2048 to be blocked by algorithm allowlist")
	}
	if err := pm.ValidateKeyCreation("ECDSA-P384", nil); err != nil {
		t.Fatalf("expected ECDSA-P384 to pass allowlist, got %v", err)
	}
}
