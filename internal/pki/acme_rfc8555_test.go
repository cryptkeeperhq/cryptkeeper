package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func signES256JWS(t *testing.T, priv *ecdsa.PrivateKey, header map[string]interface{}, payload interface{}) []byte {
	t.Helper()
	hBytes, _ := json.Marshal(header)
	protB64 := base64.RawURLEncoding.EncodeToString(hBytes)
	payloadB64 := ""
	if payload != nil {
		pBytes, _ := json.Marshal(payload)
		payloadB64 = base64.RawURLEncoding.EncodeToString(pBytes)
	}
	digest := sha256.Sum256([]byte(protB64 + "." + payloadB64))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	out, _ := json.Marshal(JWSMessage{
		Protected: protB64,
		Payload:   payloadB64,
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	})
	return out
}

func TestACMERFC8555_JWSAndEABFlow(t *testing.T) {
	svc, err := NewService(NewMemoryStore(), nil, DerivePKIBarrierKey([]byte("test-barrier-key")))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ca, err := svc.CreateDevIntermediate("acme-subca", "ACME Test Sub-CA", "CryptKeeper", "default", "admin")
	if err != nil {
		t.Fatalf("CreateDevIntermediate: %v", err)
	}

	engine := NewACMEEngine(svc)
	eab, err := engine.CreateEABKey("cert-manager-test", ca.ID, true, 60, "admin")
	if err != nil {
		t.Fatalf("CreateEABKey: %v", err)
	}

	// Client generates an ACME account ECDSA P-256 keypair
	acctKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	xBuf := make([]byte, 32)
	yBuf := make([]byte, 32)
	acctKey.X.FillBytes(xBuf)
	acctKey.Y.FillBytes(yBuf)
	jwk := map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(xBuf),
		"y":   base64.RawURLEncoding.EncodeToString(yBuf),
	}
	jwkBytes, _ := json.Marshal(jwk)

	// Build RFC 8555 EAB inner JWS (HS256 signed with eab.HMACKeyB64)
	eabProtBytes, _ := json.Marshal(map[string]string{"alg": "HS256", "kid": eab.KID, "url": "https://ck.local/api/acme/new-account"})
	eabProt := base64.RawURLEncoding.EncodeToString(eabProtBytes)
	eabPayload := base64.RawURLEncoding.EncodeToString(jwkBytes)
	hmacSecret, _ := base64.RawURLEncoding.DecodeString(eab.HMACKeyB64)
	mac := hmac.New(sha256.New, hmacSecret)
	mac.Write([]byte(eabProt + "." + eabPayload))
	eabJWS := JWSMessage{
		Protected: eabProt,
		Payload:   eabPayload,
		Signature: base64.RawURLEncoding.EncodeToString(mac.Sum(nil)),
	}

	// 1. Register ACME account via outer ES256 JWS + EAB
	regBody := signES256JWS(t, acctKey, map[string]interface{}{
		"alg":   "ES256",
		"nonce": engine.NewNonce(),
		"url":   "https://ck.local/api/acme/new-account",
		"jwk":   json.RawMessage(jwkBytes),
	}, map[string]interface{}{
		"termsOfServiceAgreed":   true,
		"contact":                []string{"mailto:ops@corp.internal"},
		"externalAccountBinding": eabJWS,
	})
	hdr, payload, _, err := engine.VerifyJWS(regBody, false, "https://ck.local/api/acme/new-account")
	if err != nil {
		t.Fatalf("VerifyJWS new-account: %v", err)
	}
	// Replaying the same JWS must fail due to one-time Replay-Nonce consumption
	if _, _, _, replayErr := engine.VerifyJWS(regBody, false, "https://ck.local/api/acme/new-account"); replayErr == nil {
		t.Fatalf("expected Replay-Nonce replay to be rejected")
	}
	acct, err := engine.RegisterAccountJWS(hdr, payload)
	if err != nil {
		t.Fatalf("RegisterAccountJWS: %v", err)
	}

	// 2. Verify subsequent kid-authenticated JWS request
	orderReq := signES256JWS(t, acctKey, map[string]interface{}{
		"alg":   "ES256",
		"nonce": engine.NewNonce(),
		"url":   "https://ck.local/api/acme/new-order",
		"kid":   "https://ck.local/api/acme/account/" + acct.ID,
	}, map[string]interface{}{
		"identifiers": []map[string]string{{"type": "dns", "value": "payments.default.svc"}},
	})
	_, _, resolvedAcct, err := engine.VerifyJWS(orderReq, true, "https://ck.local/api/acme/new-order")
	if err != nil || resolvedAcct.ID != acct.ID {
		t.Fatalf("VerifyJWS kid: err=%v acct=%v", err, resolvedAcct)
	}

	// 3. Create & Finalize order with DER base64url CSR + EAB PQC hybrid defaults
	order, err := engine.CreateOrderForAccount(acct.ID, []string{"payments.default.svc"})
	if err != nil {
		t.Fatalf("CreateOrderForAccount: %v", err)
	}
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "payments.default.svc"},
		DNSNames: []string{"payments.default.svc"},
	}, leafKey)
	csrPEM, err := DecodeBase64URLDERCSR(base64.RawURLEncoding.EncodeToString(csrDER))
	if err != nil {
		t.Fatalf("DecodeBase64URLDERCSR: %v", err)
	}
	subID, pqc, ttl := engine.EABDefaultsForAccount(acct)
	if subID != ca.ID || !pqc || ttl != 60 {
		t.Fatalf("unexpected EAB defaults: sub=%s pqc=%v ttl=%d", subID, pqc, ttl)
	}
	finalized, bundle, err := engine.FinalizeOrderWithTTL(order.ID, csrPEM, subID, pqc, ttl)
	if err != nil {
		t.Fatalf("FinalizeOrderWithTTL: %v", err)
	}
	if finalized.Status != "valid" || bundle == nil || finalized.CertificatePEM == "" {
		t.Fatalf("expected valid finalized order with cert PEM, got status=%s", finalized.Status)
	}
}
