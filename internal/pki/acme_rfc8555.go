package pki

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/go-pg/pg/v10"
	"github.com/google/uuid"
)

// ACMEEABKey represents an RFC 8555 §7.3.4 External Account Binding credential
// used by cert-manager ClusterIssuers, certbot, and lego to register against CryptKeeper.
// HMACKeyB64 is returned once on creation; in PostgreSQL it is stored barrier-encrypted ("enc:...").
type ACMEEABKey struct {
	tableName      struct{}  `pg:"acme_eab_keys"`
	KID            string    `json:"kid" pg:"kid,pk"`
	Name           string    `json:"name" pg:"name"`
	HMACKeyB64     string    `json:"hmac_key,omitempty" pg:"hmac_key_b64"`
	IntermediateID string    `json:"intermediate_id,omitempty" pg:"intermediate_id"`
	PQCHybrid      bool      `json:"pqc_hybrid" pg:"pqc_hybrid"`
	MaxTTLDays     int       `json:"max_ttl_days" pg:"max_ttl_days"`
	CreatedBy      string    `json:"created_by" pg:"created_by"`
	Revoked        bool      `json:"revoked" pg:"revoked"`
	CreatedAt      time.Time `json:"created_at" pg:"created_at"`
}

// ACMEAccount represents a registered RFC 8555 ACME account bound to a JWK public key.
type ACMEAccount struct {
	tableName     struct{}  `pg:"acme_accounts"`
	ID            string    `json:"id" pg:"id,pk"`
	EABKID        string    `json:"eab_kid,omitempty" pg:"eab_kid"`
	JWKThumbprint string    `json:"jwk_thumbprint" pg:"jwk_thumbprint"`
	JWKJSON       string    `json:"-" pg:"jwk_json"`
	ContactJSON   string    `json:"-" pg:"contact_json"`
	Status        string    `json:"status" pg:"status"`
	CreatedAt     time.Time `json:"created_at" pg:"created_at"`
}

type acmeOrderRow struct {
	tableName       struct{}  `pg:"acme_orders"`
	ID              string    `pg:"id,pk"`
	AccountID       string    `pg:"account_id"`
	Status          string    `pg:"status"`
	IdentifiersJSON string    `pg:"identifiers_json"`
	CertificateID   string    `pg:"certificate_id"`
	CertificatePEM  string    `pg:"certificate_pem"`
	ExpiresAt       time.Time `pg:"expires_at"`
	CreatedAt       time.Time `pg:"created_at"`
}

// AttachDB attaches PostgreSQL persistence to ACMEEngine so accounts, EAB keys, nonces, and
// orders survive restarts and work seamlessly across multi-replica HA pods.
func (a *ACMEEngine) AttachDB(db *pg.DB) {
	if db == nil {
		return
	}
	_, _ = db.Exec(`
		CREATE TABLE IF NOT EXISTS acme_eab_keys (
			kid TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			hmac_key_b64 TEXT NOT NULL,
			intermediate_id TEXT NOT NULL DEFAULT '',
			pqc_hybrid BOOLEAN NOT NULL DEFAULT FALSE,
			max_ttl_days INT NOT NULL DEFAULT 90,
			created_by TEXT NOT NULL DEFAULT '',
			revoked BOOLEAN NOT NULL DEFAULT FALSE,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS acme_accounts (
			id TEXT PRIMARY KEY,
			eab_kid TEXT NOT NULL DEFAULT '',
			jwk_thumbprint TEXT NOT NULL,
			jwk_json TEXT NOT NULL,
			contact_json TEXT NOT NULL DEFAULT '[]',
			status TEXT NOT NULL DEFAULT 'valid',
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS acme_orders (
			id TEXT PRIMARY KEY,
			account_id TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'ready',
			identifiers_json TEXT NOT NULL DEFAULT '[]',
			certificate_id TEXT NOT NULL DEFAULT '',
			certificate_pem TEXT NOT NULL DEFAULT '',
			expires_at TIMESTAMPTZ NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS acme_nonces (
			nonce TEXT PRIMARY KEY,
			expires_at TIMESTAMPTZ NOT NULL
		);
	`)
	a.mu.Lock()
	a.db = db
	a.mu.Unlock()
}

func (a *ACMEEngine) encryptEABSecret(kid, plaintextB64 string) (string, error) {
	if a.pki == nil {
		return plaintextB64, nil
	}
	sealed, err := a.pki.sealKey([]byte(plaintextB64), "acme:eab:"+kid)
	if err != nil {
		return "", err
	}
	return "enc:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func (a *ACMEEngine) decryptEABSecret(kid, stored string) (string, error) {
	if !strings.HasPrefix(stored, "enc:") {
		return stored, nil
	}
	if a.pki == nil {
		return "", errors.New("acme: PKI barrier unavailable")
	}
	bk, err := a.pki.currentBarrierKey()
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, "enc:"))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(bk)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("acme: corrupt encrypted EAB key")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte("acme:eab:"+kid))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// consumeNonce atomically validates and consumes a one-time RFC 8555 Replay-Nonce.
func (a *ACMEEngine) consumeNonce(nonce string) error {
	nonce = strings.TrimSpace(nonce)
	if nonce == "" {
		return errors.New("acme: missing Replay-Nonce in JWS header")
	}
	a.mu.RLock()
	db := a.db
	a.mu.RUnlock()

	if db != nil {
		res, err := db.Exec(`DELETE FROM acme_nonces WHERE nonce = ? AND expires_at > NOW()`, nonce)
		if err != nil {
			return fmt.Errorf("acme: nonce verification failed: %w", err)
		}
		if res.RowsAffected() == 0 {
			return errors.New("acme: badNonce (invalid, expired, or already used)")
		}
		return nil
	}

	now := time.Now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.nonces[nonce]
	if !ok || now.After(exp) {
		delete(a.nonces, nonce)
		return errors.New("acme: badNonce (invalid, expired, or already used)")
	}
	delete(a.nonces, nonce)
	return nil
}

// CreateEABKey mints a new RFC 8555 External Account Binding credential (kid + 32-byte base64url HMAC key).
// The HMAC key is returned once in the response and stored encrypted under the PKI barrier key.
func (a *ACMEEngine) CreateEABKey(name, intermediateID string, pqcHybrid bool, maxTTLDays int, actor string) (*ACMEEABKey, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("acme: EAB key name is required")
	}
	if maxTTLDays <= 0 || maxTTLDays > 365 {
		maxTTLDays = 90
	}
	rawHMAC := make([]byte, 32)
	if _, err := rand.Read(rawHMAC); err != nil {
		return nil, err
	}
	kidBytes := make([]byte, 8)
	if _, err := rand.Read(kidBytes); err != nil {
		return nil, err
	}
	kid := fmt.Sprintf("ck-eab-%x", kidBytes)
	plainHMAC := base64.RawURLEncoding.EncodeToString(rawHMAC)
	encHMAC, err := a.encryptEABSecret(kid, plainHMAC)
	if err != nil {
		return nil, fmt.Errorf("acme: encrypt EAB secret: %w", err)
	}

	stored := &ACMEEABKey{
		KID:            kid,
		Name:           strings.TrimSpace(name),
		HMACKeyB64:     encHMAC,
		IntermediateID: strings.TrimSpace(intermediateID),
		PQCHybrid:      pqcHybrid,
		MaxTTLDays:     maxTTLDays,
		CreatedBy:      actor,
		CreatedAt:      time.Now().UTC(),
	}
	a.mu.Lock()
	if a.eabKeys == nil {
		a.eabKeys = make(map[string]*ACMEEABKey)
	}
	a.eabKeys[stored.KID] = stored
	db := a.db
	a.mu.Unlock()

	if db != nil {
		if _, err := db.Model(stored).Insert(); err != nil {
			return nil, fmt.Errorf("acme: persist EAB key: %w", err)
		}
	}

	resp := *stored
	resp.HMACKeyB64 = plainHMAC
	return &resp, nil
}

// ListEABKeys returns all EAB credentials with their HMAC secrets redacted (never nil JSON).
func (a *ACMEEngine) ListEABKeys() []*ACMEEABKey {
	a.mu.RLock()
	db := a.db
	a.mu.RUnlock()

	if db != nil {
		rows := make([]*ACMEEABKey, 0)
		if err := db.Model(&rows).Order("created_at DESC").Select(); err == nil {
			for _, r := range rows {
				r.HMACKeyB64 = ""
			}
			return rows
		}
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]*ACMEEABKey, 0, len(a.eabKeys))
	for _, k := range a.eabKeys {
		cp := *k
		cp.HMACKeyB64 = ""
		out = append(out, &cp)
	}
	return out
}

// RevokeEABKey disables an EAB credential so new ACME accounts cannot register with it.
func (a *ACMEEngine) RevokeEABKey(kid string) error {
	a.mu.Lock()
	if k, ok := a.eabKeys[kid]; ok {
		k.Revoked = true
	}
	db := a.db
	a.mu.Unlock()
	if db != nil {
		_, err := db.Model((*ACMEEABKey)(nil)).Set("revoked = ?", true).Where("kid = ?", kid).Update()
		return err
	}
	return nil
}

func (a *ACMEEngine) lookupEABKey(kid string) (*ACMEEABKey, error) {
	a.mu.RLock()
	db := a.db
	k := a.eabKeys[kid]
	a.mu.RUnlock()
	var found *ACMEEABKey
	if db != nil {
		var row ACMEEABKey
		if err := db.Model(&row).Where("kid = ?", kid).First(); err == nil {
			found = &row
		}
	}
	if found == nil && k != nil {
		cp := *k
		found = &cp
	}
	if found == nil {
		return nil, fmt.Errorf("acme: unknown EAB key ID %q", kid)
	}
	dec, err := a.decryptEABSecret(found.KID, found.HMACKeyB64)
	if err != nil {
		return nil, err
	}
	found.HMACKeyB64 = dec
	return found, nil
}

// ============================================================================
// Minimal RFC 8555 JWS Verifier (ES256, ES384, RS256, EdDSA, HS256 for EAB)
// ============================================================================

type JWSMessage struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type JWSProtectedHeader struct {
	Alg   string          `json:"alg"`
	Nonce string          `json:"nonce,omitempty"`
	URL   string          `json:"url,omitempty"`
	KID   string          `json:"kid,omitempty"`
	JWK   json.RawMessage `json:"jwk,omitempty"`
}

type rawJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

func parseJWKPublicKey(jwkBytes []byte) (crypto.PublicKey, error) {
	var j rawJWK
	if err := json.Unmarshal(jwkBytes, &j); err != nil {
		return nil, fmt.Errorf("acme: invalid JWK: %w", err)
	}
	switch j.Kty {
	case "EC":
		var curve elliptic.Curve
		switch j.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return nil, fmt.Errorf("acme: unsupported EC curve %q", j.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(j.X)
		if err != nil {
			return nil, err
		}
		yb, err := base64.RawURLEncoding.DecodeString(j.Y)
		if err != nil {
			return nil, err
		}
		x := new(big.Int).SetBytes(xb)
		y := new(big.Int).SetBytes(yb)
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("acme: EC JWK point is not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(j.N)
		if err != nil {
			return nil, err
		}
		eb, err := base64.RawURLEncoding.DecodeString(j.E)
		if err != nil {
			return nil, err
		}
		n := new(big.Int).SetBytes(nb)
		e := int(new(big.Int).SetBytes(eb).Int64())
		if n.BitLen() < 2048 || e < 3 || e%2 == 0 {
			return nil, errors.New("acme: RSA JWK must be >= 2048 bits with valid odd exponent")
		}
		return &rsa.PublicKey{N: n, E: e}, nil
	case "OKP":
		if j.Crv != "Ed25519" {
			return nil, fmt.Errorf("acme: unsupported OKP curve %q", j.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(j.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, errors.New("acme: invalid Ed25519 JWK")
		}
		return ed25519.PublicKey(xb), nil
	default:
		return nil, fmt.Errorf("acme: unsupported JWK key type %q", j.Kty)
	}
}

func verifyJWSSignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "ES256":
		ek, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("acme: ES256 requires EC public key")
		}
		if len(sig) != 64 {
			return errors.New("acme: invalid ES256 signature length")
		}
		h := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(ek, h[:], r, s) {
			return errors.New("acme: ES256 signature verification failed")
		}
		return nil
	case "ES384":
		ek, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("acme: ES384 requires EC public key")
		}
		if len(sig) != 96 {
			return errors.New("acme: invalid ES384 signature length")
		}
		h := sha512.Sum384(signingInput)
		r := new(big.Int).SetBytes(sig[:48])
		s := new(big.Int).SetBytes(sig[48:])
		if !ecdsa.Verify(ek, h[:], r, s) {
			return errors.New("acme: ES384 signature verification failed")
		}
		return nil
	case "RS256":
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("acme: RS256 requires RSA public key")
		}
		h := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(rk, crypto.SHA256, h[:], sig)
	case "EdDSA":
		edk, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("acme: EdDSA requires Ed25519 public key")
		}
		if !ed25519.Verify(edk, signingInput, sig) {
			return errors.New("acme: EdDSA signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("acme: unsupported JWS algorithm %q", alg)
	}
}

// canonicalJWKThumbprint computes an RFC 7638 SHA-256 JWK thumbprint independent of JSON key order or whitespace.
func canonicalJWKThumbprint(jwkBytes []byte) (string, error) {
	var j rawJWK
	if err := json.Unmarshal(jwkBytes, &j); err != nil {
		return "", fmt.Errorf("acme: invalid JWK for thumbprint: %w", err)
	}
	var canonical string
	switch j.Kty {
	case "EC":
		canonical = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, j.Crv, j.X, j.Y)
	case "RSA":
		canonical = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, j.E, j.N)
	case "OKP":
		canonical = fmt.Sprintf(`{"crv":%q,"kty":"OKP","x":%q}`, j.Crv, j.X)
	default:
		return "", fmt.Errorf("acme: unsupported JWK kty %q", j.Kty)
	}
	h := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(h[:]), nil
}

// VerifyJWS verifies an RFC 8555 JWS request: validates signature, one-time Replay-Nonce,
// expected request URL (when non-empty), kid/jwk exclusivity, and active account status.
func (a *ACMEEngine) VerifyJWS(rawBody []byte, requireAccount bool, expectedURL string) (*JWSProtectedHeader, []byte, *ACMEAccount, error) {
	var msg JWSMessage
	if err := json.Unmarshal(rawBody, &msg); err != nil {
		return nil, nil, nil, fmt.Errorf("acme: malformed JWS body: %w", err)
	}
	protBytes, err := base64.RawURLEncoding.DecodeString(msg.Protected)
	if err != nil {
		return nil, nil, nil, errors.New("acme: invalid base64url protected header")
	}
	var hdr JWSProtectedHeader
	if err := json.Unmarshal(protBytes, &hdr); err != nil {
		return nil, nil, nil, errors.New("acme: invalid protected header JSON")
	}
	if hdr.KID != "" && len(hdr.JWK) > 0 {
		return nil, nil, nil, errors.New("acme: JWS header must not contain both kid and jwk")
	}
	if expectedURL != "" && hdr.URL != expectedURL {
		return nil, nil, nil, fmt.Errorf("acme: JWS url mismatch (got %q, expected %q)", hdr.URL, expectedURL)
	}
	if err := a.consumeNonce(hdr.Nonce); err != nil {
		return nil, nil, nil, err
	}

	var payloadBytes []byte
	if msg.Payload != "" {
		payloadBytes, err = base64.RawURLEncoding.DecodeString(msg.Payload)
		if err != nil {
			return nil, nil, nil, errors.New("acme: invalid base64url payload")
		}
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(msg.Signature)
	if err != nil {
		return nil, nil, nil, errors.New("acme: invalid base64url signature")
	}

	var pub crypto.PublicKey
	var acct *ACMEAccount
	if hdr.KID != "" {
		acctID := hdr.KID
		if idx := strings.LastIndex(acctID, "/"); idx != -1 {
			acctID = acctID[idx+1:]
		}
		acct, err = a.GetAccount(acctID)
		if err != nil {
			return nil, nil, nil, err
		}
		if acct.Status != "valid" {
			return nil, nil, nil, errors.New("acme: account is not valid")
		}
		pub, err = parseJWKPublicKey([]byte(acct.JWKJSON))
		if err != nil {
			return nil, nil, nil, err
		}
	} else if len(hdr.JWK) > 0 && !requireAccount {
		pub, err = parseJWKPublicKey(hdr.JWK)
		if err != nil {
			return nil, nil, nil, err
		}
	} else {
		return nil, nil, nil, errors.New("acme: JWS must contain kid or jwk")
	}

	signingInput := []byte(msg.Protected + "." + msg.Payload)
	if err := verifyJWSSignature(hdr.Alg, pub, signingInput, sigBytes); err != nil {
		return nil, nil, nil, err
	}
	return &hdr, payloadBytes, acct, nil
}

// RegisterAccountJWS validates an RFC 8555 new-account JWS request (with mandatory External Account Binding
// cryptographically bound to the outer JWK thumbprint and URL) and persists the ACME account.
func (a *ACMEEngine) RegisterAccountJWS(hdr *JWSProtectedHeader, payloadBytes []byte) (*ACMEAccount, error) {
	if len(hdr.JWK) == 0 {
		return nil, errors.New("acme: new-account requires embedded jwk")
	}
	var body struct {
		Contact                []string    `json:"contact"`
		TermsOfServiceAgreed   bool        `json:"termsOfServiceAgreed"`
		ExternalAccountBinding *JWSMessage `json:"externalAccountBinding"`
	}
	if len(payloadBytes) > 0 {
		if err := json.Unmarshal(payloadBytes, &body); err != nil {
			return nil, fmt.Errorf("acme: invalid new-account payload: %w", err)
		}
	}
	if body.ExternalAccountBinding == nil {
		return nil, errors.New("acme: externalAccountBinding (EAB) is required to register an ACME account")
	}

	// Verify EAB inner JWS (HS256 signed by the EAB HMAC key, binding outer JWK & URL per RFC 8555 §7.3.4)
	eab := body.ExternalAccountBinding
	eabProtBytes, err := base64.RawURLEncoding.DecodeString(eab.Protected)
	if err != nil {
		return nil, errors.New("acme: invalid EAB protected header")
	}
	var eabHdr JWSProtectedHeader
	if err := json.Unmarshal(eabProtBytes, &eabHdr); err != nil {
		return nil, errors.New("acme: invalid EAB header JSON")
	}
	if eabHdr.Alg != "HS256" || eabHdr.KID == "" {
		return nil, errors.New("acme: EAB must use HS256 with a valid kid")
	}
	if hdr.URL != "" && eabHdr.URL != hdr.URL {
		return nil, errors.New("acme: EAB protected url does not match outer request url")
	}
	eabPayloadBytes, err := base64.RawURLEncoding.DecodeString(eab.Payload)
	if err != nil {
		return nil, errors.New("acme: invalid EAB payload encoding")
	}
	outerThumb, err := canonicalJWKThumbprint(hdr.JWK)
	if err != nil {
		return nil, err
	}
	eabThumb, err := canonicalJWKThumbprint(eabPayloadBytes)
	if err != nil {
		return nil, fmt.Errorf("acme: EAB payload is not a valid JWK: %w", err)
	}
	if !hmac.Equal([]byte(outerThumb), []byte(eabThumb)) {
		return nil, errors.New("acme: EAB payload JWK does not match outer account JWK")
	}

	eabKey, err := a.lookupEABKey(eabHdr.KID)
	if err != nil {
		return nil, err
	}
	if eabKey.Revoked {
		return nil, errors.New("acme: EAB credential has been revoked")
	}
	hmacSecret, err := base64.RawURLEncoding.DecodeString(eabKey.HMACKeyB64)
	if err != nil {
		return nil, errors.New("acme: corrupted EAB HMAC key")
	}
	eabSig, err := base64.RawURLEncoding.DecodeString(eab.Signature)
	if err != nil {
		return nil, errors.New("acme: invalid EAB signature encoding")
	}
	mac := hmac.New(sha256.New, hmacSecret)
	mac.Write([]byte(eab.Protected + "." + eab.Payload))
	if !hmac.Equal(mac.Sum(nil), eabSig) {
		return nil, errors.New("acme: EAB HMAC verification failed")
	}

	contactRaw, _ := json.Marshal(body.Contact)
	acct := &ACMEAccount{
		ID:            uuid.New().String(),
		EABKID:        eabKey.KID,
		JWKThumbprint: outerThumb,
		JWKJSON:       string(hdr.JWK),
		ContactJSON:   string(contactRaw),
		Status:        "valid",
		CreatedAt:     time.Now().UTC(),
	}

	a.mu.Lock()
	if a.accounts == nil {
		a.accounts = make(map[string]*ACMEAccount)
	}
	a.accounts[acct.ID] = acct
	db := a.db
	a.mu.Unlock()

	if db != nil {
		if _, err := db.Model(acct).Insert(); err != nil {
			return nil, fmt.Errorf("acme: persist account: %w", err)
		}
	}
	return acct, nil
}

// GetAccount loads an ACME account by ID from PostgreSQL or memory.
func (a *ACMEEngine) GetAccount(id string) (*ACMEAccount, error) {
	a.mu.RLock()
	db := a.db
	acct := a.accounts[id]
	a.mu.RUnlock()
	if db != nil {
		var row ACMEAccount
		if err := db.Model(&row).Where("id = ?", id).First(); err == nil {
			return &row, nil
		}
	}
	if acct != nil {
		return acct, nil
	}
	return nil, fmt.Errorf("acme: account %q not found", id)
}

// EABDefaultsForAccount returns the Sub-CA ID, PQC hybrid flag, and TTL configured on the account's EAB key.
func (a *ACMEEngine) EABDefaultsForAccount(acct *ACMEAccount) (intermediateID string, pqcHybrid bool, ttlDays int) {
	ttlDays = 90
	if acct == nil || acct.EABKID == "" {
		return "", false, ttlDays
	}
	if k, err := a.lookupEABKey(acct.EABKID); err == nil && k != nil {
		if k.MaxTTLDays > 0 {
			ttlDays = k.MaxTTLDays
		}
		return k.IntermediateID, k.PQCHybrid, ttlDays
	}
	return "", false, ttlDays
}

// DecodeBase64URLDERCSR converts an RFC 8555 base64url DER-encoded CSR into PEM format.
func DecodeBase64URLDERCSR(b64url string) (string, error) {
	der, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(b64url))
	if err != nil {
		return "", fmt.Errorf("acme: invalid base64url CSR: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

func (a *ACMEEngine) persistOrder(order *ACMEOrder) {
	a.mu.RLock()
	db := a.db
	a.mu.RUnlock()
	if db == nil || order == nil {
		return
	}
	idsJSON, _ := json.Marshal(order.Identifiers)
	row := &acmeOrderRow{
		ID:              order.ID,
		AccountID:       order.AccountID,
		Status:          order.Status,
		IdentifiersJSON: string(idsJSON),
		CertificateID:   order.CertificateID,
		CertificatePEM:  order.CertificatePEM,
		ExpiresAt:       order.ExpiresAt,
		CreatedAt:       order.CreatedAt,
	}
	_, _ = db.Model(row).OnConflict("(id) DO UPDATE").Set("status = EXCLUDED.status, certificate_id = EXCLUDED.certificate_id, certificate_pem = EXCLUDED.certificate_pem").Insert()
}

func (a *ACMEEngine) loadOrderFromDB(id string) (*ACMEOrder, bool) {
	a.mu.RLock()
	db := a.db
	a.mu.RUnlock()
	if db == nil {
		return nil, false
	}
	var row acmeOrderRow
	if err := db.Model(&row).Where("id = ?", id).First(); err != nil {
		return nil, false
	}
	var ids []string
	_ = json.Unmarshal([]byte(row.IdentifiersJSON), &ids)
	return &ACMEOrder{
		ID:             row.ID,
		AccountID:      row.AccountID,
		Status:         row.Status,
		Identifiers:    ids,
		CertificateID:  row.CertificateID,
		CertificatePEM: row.CertificatePEM,
		ExpiresAt:      row.ExpiresAt,
		CreatedAt:      row.CreatedAt,
	}, true
}

func (a *ACMEEngine) listOrdersFromDB() ([]*ACMEOrder, bool) {
	a.mu.RLock()
	db := a.db
	a.mu.RUnlock()
	if db == nil {
		return nil, false
	}
	var rows []acmeOrderRow
	if err := db.Model(&rows).Order("created_at DESC").Limit(100).Select(); err != nil {
		return nil, false
	}
	out := make([]*ACMEOrder, 0, len(rows))
	for _, row := range rows {
		var ids []string
		_ = json.Unmarshal([]byte(row.IdentifiersJSON), &ids)
		out = append(out, &ACMEOrder{
			ID:             row.ID,
			AccountID:      row.AccountID,
			Status:         row.Status,
			Identifiers:    ids,
			CertificateID:  row.CertificateID,
			CertificatePEM: row.CertificatePEM,
			ExpiresAt:      row.ExpiresAt,
			CreatedAt:      row.CreatedAt,
		})
	}
	return out, true
}
