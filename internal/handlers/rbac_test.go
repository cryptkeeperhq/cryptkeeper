package handlers

import (
	"testing"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
)

func TestGranularResourceScopedRBAC(t *testing.T) {
	// 1. User scoped to specific secret namespaces with read/list only
	secretBinding := models.RoleBinding{
		Role:             models.RoleSecretsEditor,
		ResourceType:     "secret",
		ResourcePatterns: []string{"/projects/foo/*", "/projects/payments"},
		Actions:          []string{"read", "list"},
	}
	if !BindingAllows(secretBinding, "secret", "read", "/projects/foo") {
		t.Fatal("expected read on /projects/foo to be allowed")
	}
	if !BindingAllows(secretBinding, "secret", "list", "/projects/foo/sub") {
		t.Fatal("expected list on /projects/foo/sub to be allowed")
	}
	if !BindingAllows(secretBinding, "secret", "read", "/projects/payments") {
		t.Fatal("expected read on /projects/payments to be allowed")
	}
	if BindingAllows(secretBinding, "secret", "delete", "/projects/foo") {
		t.Fatal("expected delete on /projects/foo to be DENIED by actions=[read,list]")
	}
	if BindingAllows(secretBinding, "secret", "read", "/projects/hr") {
		t.Fatal("expected read on /projects/hr to be DENIED by resource_patterns")
	}
	if BindingAllows(secretBinding, "kms", "encrypt", "prod-key") {
		t.Fatal("expected kms encrypt to be DENIED for secret-scoped binding")
	}

	// 2. Service token scoped to specific KMS keys with encrypt/decrypt only
	kmsBinding := models.RoleBinding{
		Role:             models.RoleKMSOperator,
		ResourceType:     "kms",
		ResourcePatterns: []string{"billing-*", "prod-pqc-kem"},
		Actions:          []string{"encrypt", "decrypt", "list"},
	}
	if !BindingAllows(kmsBinding, "kms", "encrypt", "billing-aes-key") {
		t.Fatal("expected encrypt on billing-aes-key to be allowed")
	}
	if !BindingAllows(kmsBinding, "kms", "decrypt", "prod-pqc-kem") {
		t.Fatal("expected decrypt on prod-pqc-kem to be allowed")
	}
	if BindingAllows(kmsBinding, "kms", "rotate", "billing-aes-key") {
		t.Fatal("expected rotate on billing-aes-key to be DENIED")
	}
	if BindingAllows(kmsBinding, "kms", "encrypt", "hr-master-key") {
		t.Fatal("expected encrypt on hr-master-key to be DENIED")
	}

	// 3. Full Admin wildcard
	adminBinding := models.RoleBinding{
		Role:             models.RoleAdmin,
		ResourceType:     "*",
		ResourcePatterns: []string{"*"},
	}
	if !BindingAllows(adminBinding, "kms", "rotate", "any-key") || !BindingAllows(adminBinding, "secret", "delete", "/projects/hr") {
		t.Fatal("expected admin wildcard binding to allow all resources and actions")
	}
}
