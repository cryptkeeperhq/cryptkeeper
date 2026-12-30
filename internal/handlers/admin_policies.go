package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/cluster"
	"github.com/go-pg/pg/v10"
)

// GovernancePolicy defines cluster-wide cryptographic and compliance guardrails
// enforced across KMS, PKI, Secrets Vault, and Auth.
type GovernancePolicy struct {
	AllowedKeyAlgorithms []string `json:"allowed_key_algorithms"` // Empty = all supported algorithms allowed
	RequirePQCOnly       bool     `json:"require_pqc_only"`       // When true, only FIPS 203/204 / Hybrid PQC algorithms allowed
	MaxCertTTLDays       int      `json:"max_cert_ttl_days"`      // 0 = no cap
	RequiredTags         []string `json:"required_tags"`          // e.g. ["owner", "app", "env"]
	SessionTTLHours      int      `json:"session_ttl_hours"`      // Default 24 (clamped 1..720)
}

func DefaultGovernancePolicy() GovernancePolicy {
	return GovernancePolicy{
		AllowedKeyAlgorithms: []string{},
		RequirePQCOnly:       false,
		MaxCertTTLDays:       0,
		RequiredTags:         []string{},
		SessionTTLHours:      24,
	}
}

func isPQCAlgorithm(alg string) bool {
	u := strings.ToUpper(strings.TrimSpace(alg))
	return strings.Contains(u, "ML-KEM") || strings.Contains(u, "ML-DSA") || strings.Contains(u, "SLH-DSA") || strings.Contains(u, "X-WING")
}

type PolicyManager struct {
	db     *pg.DB
	mu     sync.RWMutex
	policy GovernancePolicy
}

func NewPolicyManager(db *pg.DB) *PolicyManager {
	pm := &PolicyManager{
		db:     db,
		policy: DefaultGovernancePolicy(),
	}
	if db != nil {
		pm.Reload()
	}
	return pm
}

func (pm *PolicyManager) Reload() {
	if pm == nil || pm.db == nil {
		return
	}
	var row systemSettingRow
	if err := pm.db.Model(&row).Where("key = ?", "governance_policy").First(); err != nil {
		return
	}
	p := DefaultGovernancePolicy()
	if err := json.Unmarshal([]byte(row.ValueJSON), &p); err == nil {
		p = normalizePolicy(p)
		pm.mu.Lock()
		pm.policy = p
		pm.mu.Unlock()
	}
}

func normalizePolicy(p GovernancePolicy) GovernancePolicy {
	if p.SessionTTLHours < 1 {
		p.SessionTTLHours = 24
	}
	if p.SessionTTLHours > 720 {
		p.SessionTTLHours = 720
	}
	if p.MaxCertTTLDays < 0 {
		p.MaxCertTTLDays = 0
	}
	algs := make([]string, 0, len(p.AllowedKeyAlgorithms))
	for _, a := range p.AllowedKeyAlgorithms {
		if s := strings.TrimSpace(a); s != "" {
			algs = append(algs, s)
		}
	}
	p.AllowedKeyAlgorithms = algs

	tags := make([]string, 0, len(p.RequiredTags))
	for _, t := range p.RequiredTags {
		if s := strings.TrimSpace(t); s != "" {
			tags = append(tags, s)
		}
	}
	p.RequiredTags = tags
	return p
}

func (pm *PolicyManager) Get() GovernancePolicy {
	if pm == nil {
		return DefaultGovernancePolicy()
	}
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.policy
}

func (pm *PolicyManager) Set(p GovernancePolicy, actor string) error {
	p = normalizePolicy(p)
	if pm == nil {
		return nil
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if pm.db != nil {
		row := &systemSettingRow{
			Key:       "governance_policy",
			ValueJSON: string(raw),
			UpdatedBy: actor,
			UpdatedAt: time.Now().UTC(),
		}
		_, err = pm.db.Model(row).
			OnConflict("(key) DO UPDATE").
			Set("value_json = EXCLUDED.value_json, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at").
			Insert()
		if err != nil {
			return err
		}
	}
	pm.mu.Lock()
	pm.policy = p
	pm.mu.Unlock()
	return nil
}

func (pm *PolicyManager) SessionDuration() time.Duration {
	hours := pm.Get().SessionTTLHours
	if hours < 1 {
		hours = 24
	}
	return time.Duration(hours) * time.Hour
}

func (pm *PolicyManager) checkRequiredTags(tags map[string]string) error {
	p := pm.Get()
	if len(p.RequiredTags) == 0 {
		return nil
	}
	var missing []string
	for _, req := range p.RequiredTags {
		val := ""
		for k, v := range tags {
			if strings.EqualFold(strings.TrimSpace(k), req) {
				val = strings.TrimSpace(v)
				break
			}
		}
		if val == "" {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("governance policy violation: missing required metadata tag(s): %s", strings.Join(missing, ", "))
	}
	return nil
}

// ValidateKeyCreation enforces PQC-only, algorithm allowlist, and required enterprise tags.
func (pm *PolicyManager) ValidateKeyCreation(algorithm string, tags map[string]string) error {
	if pm == nil {
		return nil
	}
	p := pm.Get()
	if p.RequirePQCOnly && !isPQCAlgorithm(algorithm) {
		return fmt.Errorf("governance policy violation: algorithm %q is blocked (PQC-only policy is enabled)", algorithm)
	}
	if len(p.AllowedKeyAlgorithms) > 0 {
		allowed := false
		for _, a := range p.AllowedKeyAlgorithms {
			if strings.EqualFold(a, algorithm) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("governance policy violation: algorithm %q is not in allowed list (%s)", algorithm, strings.Join(p.AllowedKeyAlgorithms, ", "))
		}
	}
	return pm.checkRequiredTags(tags)
}

// ValidateCertIssuance enforces max certificate TTL and required enterprise tags.
func (pm *PolicyManager) ValidateCertIssuance(ttlDays int, tags map[string]string) error {
	if pm == nil {
		return nil
	}
	p := pm.Get()
	if p.MaxCertTTLDays > 0 && ttlDays > p.MaxCertTTLDays {
		return fmt.Errorf("governance policy violation: certificate TTL %dd exceeds maximum allowed %dd", ttlDays, p.MaxCertTTLDays)
	}
	return pm.checkRequiredTags(tags)
}

// ValidateNamespaceCreation enforces required enterprise tags on new secret namespaces.
func (pm *PolicyManager) ValidateNamespaceCreation(tags map[string]string) error {
	if pm == nil {
		return nil
	}
	return pm.checkRequiredTags(tags)
}

func (h *Handler) GetAdminPolicies(w http.ResponseWriter, r *http.Request) {
	if h.Policies == nil {
		respondWithJSON(w, DefaultGovernancePolicy())
		return
	}
	respondWithJSON(w, h.Policies.Get())
}

func (h *Handler) UpdateAdminPolicies(w http.ResponseWriter, r *http.Request) {
	var body GovernancePolicy
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	actor := actorFromRequest(r)
	if h.Policies != nil {
		if err := h.Policies.Set(body, actor); err != nil {
			respondWithError(w, err)
			return
		}
		body = h.Policies.Get()
	}
	if h.Cluster != nil {
		_ = h.Cluster.Broadcast(cluster.Event{Type: "policy_updated", Resource: actor})
	}
	_ = h.recordWAL("ADMIN_POLICY_UPDATE", "system/policies", actor, map[string]interface{}{
		"require_pqc_only":       body.RequirePQCOnly,
		"allowed_key_algorithms": body.AllowedKeyAlgorithms,
		"max_cert_ttl_days":      body.MaxCertTTLDays,
		"required_tags":          body.RequiredTags,
		"session_ttl_hours":      body.SessionTTLHours,
	})
	respondWithJSON(w, body)
}
