package handlers

import "net/http"

// OpenAPISpec serves an OpenAPI 3.1.0 specification describing CryptKeeper's REST API
// so application teams can generate typed clients in Go, Python, TypeScript, Java, or C#.
func (h *Handler) OpenAPISpec(w http.ResponseWriter, r *http.Request) {
	spec := map[string]interface{}{
		"openapi": "3.1.0",
		"info": map[string]interface{}{
			"title":       "CryptKeeper API",
			"version":     "2.0.0",
			"description": "Post-Quantum KMS, OASIS KMIP 1.4/2.1, Offline-Root PKI & RFC 8555 ACME v2, Versioned Secrets Vault, Transform Engine, Dynamic DB Credentials, and Encrypted Hash-Chained WAL.",
		},
		"components": map[string]interface{}{
			"securitySchemes": map[string]interface{}{
				"bearerAuth": map[string]interface{}{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "JWT or ck_tok_ Service Token",
				},
			},
		},
		"security": []map[string][]string{{"bearerAuth": {}}},
		"paths": map[string]interface{}{
			"/api/auth/user": map[string]interface{}{
				"post": map[string]interface{}{"tags": []string{"Auth"}, "summary": "Authenticate local user and mint JWT"},
			},
			"/api/auth/workload/login": map[string]interface{}{
				"post": map[string]interface{}{"tags": []string{"Auth"}, "summary": "Exchange Kubernetes SA or GitHub Actions OIDC JWT for a short-lived scoped CryptKeeper token"},
			},
			"/api/kms/keys": map[string]interface{}{
				"get":  map[string]interface{}{"tags": []string{"KMS"}, "summary": "List managed classical, Post-Quantum, and Cloud CMK keys"},
				"post": map[string]interface{}{"tags": []string{"KMS"}, "summary": "Create a managed key (ML-KEM, ML-DSA, X-Wing, AES, RSA, ECDSA, or Cloud CMK/BYOK)"},
			},
			"/api/kms/keys/{id}/encrypt": map[string]interface{}{
				"post": map[string]interface{}{"tags": []string{"KMS"}, "summary": "Encrypt plaintext with a managed key"},
			},
			"/api/kms/keys/{id}/decrypt": map[string]interface{}{
				"post": map[string]interface{}{"tags": []string{"KMS"}, "summary": "Decrypt versioned ciphertext with a managed key"},
			},
			"/api/kms/keys/{id}/sign": map[string]interface{}{
				"post": map[string]interface{}{"tags": []string{"KMS"}, "summary": "Sign message with ML-DSA, Ed25519, ECDSA, RSA, or HMAC"},
			},
			"/api/kms/keys/{id}/verify": map[string]interface{}{
				"post": map[string]interface{}{"tags": []string{"KMS"}, "summary": "Verify signature against a managed key"},
			},
			"/api/kms/keys/{id}/rotate": map[string]interface{}{
				"post": map[string]interface{}{"tags": []string{"KMS"}, "summary": "Rotate a managed key to a new cryptographic version"},
			},
			"/api/secrets": map[string]interface{}{
				"get":  map[string]interface{}{"tags": []string{"Secrets"}, "summary": "List secrets in a namespace (?path=...)"},
				"post": map[string]interface{}{"tags": []string{"Secrets"}, "summary": "Create or update a secret version"},
			},
			"/api/secrets/version": map[string]interface{}{
				"get": map[string]interface{}{"tags": []string{"Secrets"}, "summary": "Read and decrypt a secret (?path=...&key=...)"},
			},
			"/api/secrets/bundle": map[string]interface{}{
				"get": map[string]interface{}{"tags": []string{"Secrets"}, "summary": "Bulk-fetch all latest decrypted secrets in a namespace as a flat JSON map (ESO dataFrom & cli run)"},
			},
			"/api/pki/v2/intermediates": map[string]interface{}{
				"get": map[string]interface{}{"tags": []string{"PKI"}, "summary": "List Intermediate CAs"},
			},
			"/api/pki/v2/certificates/issue": map[string]interface{}{
				"post": map[string]interface{}{"tags": []string{"PKI"}, "summary": "Issue an X.509 or PQC Hybrid leaf certificate"},
			},
			"/api/pki/v2/acme/eab": map[string]interface{}{
				"get":  map[string]interface{}{"tags": []string{"PKI", "ACME"}, "summary": "List RFC 8555 ACME External Account Binding (EAB) credentials"},
				"post": map[string]interface{}{"tags": []string{"PKI", "ACME"}, "summary": "Create an ACME EAB credential for cert-manager / certbot / lego"},
			},
			"/api/acme/directory": map[string]interface{}{
				"get": map[string]interface{}{"tags": []string{"ACME"}, "summary": "RFC 8555 ACME v2 directory (supports JWS+EAB and Bearer auth)"},
			},
			"/api/transform/encode": map[string]interface{}{
				"post": map[string]interface{}{"tags": []string{"Transform"}, "summary": "Encode value using FF1 FPE, masking, tokenization, or blind index"},
			},
			"/api/transform/redact": map[string]interface{}{
				"post": map[string]interface{}{"tags": []string{"Transform"}, "summary": "Redact PII in free text for LLM prompts"},
			},
			"/api/db/roles": map[string]interface{}{
				"get":  map[string]interface{}{"tags": []string{"Dynamic Credentials"}, "summary": "List dynamic PostgreSQL credential roles"},
				"post": map[string]interface{}{"tags": []string{"Dynamic Credentials"}, "summary": "Create a dynamic PostgreSQL credential role"},
			},
			"/api/db/roles/{name}/creds": map[string]interface{}{
				"post": map[string]interface{}{"tags": []string{"Dynamic Credentials"}, "summary": "Mint short-lived dynamic PostgreSQL credentials with automatic lease revocation"},
			},
			"/api/wal/verify": map[string]interface{}{
				"post": map[string]interface{}{"tags": []string{"WAL & Audit"}, "summary": "Verify full encrypted hash-chained WAL integrity and optional external anchor"},
			},
			"/api/wal/anchor": map[string]interface{}{
				"get": map[string]interface{}{"tags": []string{"WAL & Audit"}, "summary": "Read current HMAC-authenticated WAL head anchor"},
			},
			"/api/inventory/v1/cbom": map[string]interface{}{
				"get": map[string]interface{}{"tags": []string{"Inventory"}, "summary": "Export CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)"},
			},
			"/api/admin/features": map[string]interface{}{
				"get": map[string]interface{}{"tags": []string{"Admin"}, "summary": "Get global module feature toggles"},
				"put": map[string]interface{}{"tags": []string{"Admin"}, "summary": "Update global module feature toggles"},
			},
			"/api/admin/policies": map[string]interface{}{
				"get": map[string]interface{}{"tags": []string{"Admin"}, "summary": "Get cryptographic governance policies"},
				"put": map[string]interface{}{"tags": []string{"Admin"}, "summary": "Update cryptographic governance policies"},
			},
		},
	}
	respondWithJSON(w, spec)
}
