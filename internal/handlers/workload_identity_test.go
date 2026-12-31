package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestVerifyExternalWorkloadJWT_K8sAndGitHub(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	priv.X.FillBytes(xb)
	priv.Y.FillBytes(yb)
	jwks, _ := json.Marshal(map[string]interface{}{
		"keys": []map[string]string{{
			"kty": "EC",
			"kid": "k8s-sa-key-1",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(xb),
			"y":   base64.RawURLEncoding.EncodeToString(yb),
		}},
	})

	rule := &WorkloadTrustRule{
		Name:           "payments-sa",
		Issuer:         "https://kubernetes.default.svc.cluster.local",
		StaticJWKSJSON: string(jwks),
		Audience:       "cryptkeeper",
		SubjectPattern: "system:serviceaccount:payments:*",
		Role:           "secrets-editor",
	}

	// Valid K8s SA token
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": "https://kubernetes.default.svc.cluster.local",
		"aud": []string{"cryptkeeper"},
		"sub": "system:serviceaccount:payments:checkout-api",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	tok.Header["kid"] = "k8s-sa-key-1"
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("SignedString: %v", err)
	}

	claims, err := verifyExternalWorkloadJWT(signed, rule)
	if err != nil {
		t.Fatalf("verifyExternalWorkloadJWT failed: %v", err)
	}
	if claims["sub"] != "system:serviceaccount:payments:checkout-api" {
		t.Fatalf("unexpected sub: %v", claims["sub"])
	}

	// Wrong namespace must be rejected
	badTok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": "https://kubernetes.default.svc.cluster.local",
		"aud": []string{"cryptkeeper"},
		"sub": "system:serviceaccount:other-ns:evil-pod",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	badTok.Header["kid"] = "k8s-sa-key-1"
	badSigned, _ := badTok.SignedString(priv)
	if _, err := verifyExternalWorkloadJWT(badSigned, rule); err == nil {
		t.Fatalf("expected subject mismatch rejection")
	}
}
