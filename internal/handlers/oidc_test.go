package handlers

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
)

func TestOIDCClaimsAndGroupToRBACMapping(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"iss":                "https://login.microsoftonline.com/tenant-1/v2.0",
		"preferred_username": "alice@contoso.com",
		"groups":             []string{"platform-kms-admins", "payments-devs"},
	})
	fakeJWT := header + "." + base64.RawURLEncoding.EncodeToString(payloadJSON) + ".sig"

	user, groups, iss, err := ParseOIDCClaims(fakeJWT, "groups")
	if err != nil {
		t.Fatalf("ParseOIDCClaims: %v", err)
	}
	if user != "alice@contoso.com" || len(groups) != 2 || iss != "https://login.microsoftonline.com/tenant-1/v2.0" {
		t.Fatalf("unexpected parsed claims: user=%q groups=%v iss=%q", user, groups, iss)
	}

	provider := &models.OIDCProvider{
		Name:        "Entra ID",
		DefaultRole: models.RoleAuditor,
		GroupMappings: []models.OIDCGroupMapping{
			{
				Group:            "payments-devs",
				Role:             models.RoleSecretsEditor,
				ResourceType:     "secret",
				ResourcePatterns: []string{"/projects/payments/*"},
				Actions:          []string{"read", "list"},
			},
		},
	}

	resolved := ResolveOIDCGroupMappings(provider, groups)
	if len(resolved) != 1 || resolved[0].Role != models.RoleSecretsEditor || resolved[0].ResourcePatterns[0] != "/projects/payments/*" {
		t.Fatalf("unexpected resolved OIDC mappings: %+v", resolved)
	}
}
