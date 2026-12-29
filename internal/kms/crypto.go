package kms

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/sha3"
)

// IETF X-Wing domain separator label: \.//^\ (draft-connolly-cfrg-xwing-kem)
var xWingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

func xWingCombiner(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write(xWingLabel)
	return h.Sum(nil)
}

// Supported algorithms across Classical & Post-Quantum (NIST FIPS 203 / 204).
const (
	AlgAES256GCM        = "AES-256-GCM"
	AlgChaCha20Poly1305 = "ChaCha20-Poly1305"
	AlgHMACSHA256       = "HMAC-SHA256"
	AlgEd25519          = "Ed25519"
	AlgECDSAP256        = "ECDSA-P256"
	AlgECDSAP384        = "ECDSA-P384"
	AlgRSA2048          = "RSA-2048"
	AlgRSA4096          = "RSA-4096"
	AlgMLKEM768         = "ML-KEM-768"
	AlgMLKEM1024        = "ML-KEM-1024"
	AlgX25519MLKEM768   = "X25519-ML-KEM-768"
	AlgMLDSA65          = "ML-DSA-65"
	AlgMLDSA87          = "ML-DSA-87"
)

// AlgorithmInfo describes metadata for a supported algorithm.
type AlgorithmInfo struct {
	Name          string   `json:"name"`
	KeyType       string   `json:"key_type"` // symmetric, asymmetric, kem, mac
	IsPQC         bool     `json:"is_pqc"`
	Standard      string   `json:"standard"`
	DefaultUsages []string `json:"default_usages"`
}

// SupportedAlgorithms returns the full catalog of classical & PQC algorithms.
func SupportedAlgorithms() []AlgorithmInfo {
	return []AlgorithmInfo{
		{Name: AlgAES256GCM, KeyType: "symmetric", IsPQC: false, Standard: "NIST SP 800-38D", DefaultUsages: []string{"encrypt", "decrypt", "wrap", "unwrap"}},
		{Name: AlgChaCha20Poly1305, KeyType: "symmetric", IsPQC: false, Standard: "RFC 8439", DefaultUsages: []string{"encrypt", "decrypt", "wrap", "unwrap"}},
		{Name: AlgHMACSHA256, KeyType: "mac", IsPQC: false, Standard: "FIPS 198-1", DefaultUsages: []string{"mac", "verify"}},
		{Name: AlgEd25519, KeyType: "asymmetric", IsPQC: false, Standard: "RFC 8032", DefaultUsages: []string{"sign", "verify"}},
		{Name: AlgECDSAP256, KeyType: "asymmetric", IsPQC: false, Standard: "FIPS 186-5", DefaultUsages: []string{"sign", "verify"}},
		{Name: AlgECDSAP384, KeyType: "asymmetric", IsPQC: false, Standard: "FIPS 186-5", DefaultUsages: []string{"sign", "verify"}},
		{Name: AlgRSA2048, KeyType: "asymmetric", IsPQC: false, Standard: "PKCS#1 v2.2", DefaultUsages: []string{"encrypt", "decrypt", "sign", "verify"}},
		{Name: AlgRSA4096, KeyType: "asymmetric", IsPQC: false, Standard: "PKCS#1 v2.2", DefaultUsages: []string{"encrypt", "decrypt", "sign", "verify"}},
		{Name: AlgMLKEM768, KeyType: "kem", IsPQC: true, Standard: "NIST FIPS 203 (Level 3)", DefaultUsages: []string{"encapsulate", "decapsulate", "encrypt", "decrypt"}},
		{Name: AlgMLKEM1024, KeyType: "kem", IsPQC: true, Standard: "NIST FIPS 203 (Level 5)", DefaultUsages: []string{"encapsulate", "decapsulate", "encrypt", "decrypt"}},
		{Name: AlgX25519MLKEM768, KeyType: "kem", IsPQC: true, Standard: "IETF X-Wing (X25519 + FIPS 203)", DefaultUsages: []string{"encapsulate", "decapsulate", "encrypt", "decrypt"}},
		{Name: AlgMLDSA65, KeyType: "asymmetric", IsPQC: true, Standard: "NIST FIPS 204 (Level 3)", DefaultUsages: []string{"sign", "verify"}},
		{Name: AlgMLDSA87, KeyType: "asymmetric", IsPQC: true, Standard: "NIST FIPS 204 (Level 5)", DefaultUsages: []string{"sign", "verify"}},
	}
}

func lookupAlgorithm(alg string) (AlgorithmInfo, bool) {
	for _, info := range SupportedAlgorithms() {
		if info.Name == alg {
			return info, true
		}
	}
	return AlgorithmInfo{}, false
}

// hybridKEMKey serializes X25519 + ML-KEM-768 seed/public material.
type hybridKEMKey struct {
	X25519 []byte `json:"x25519"`
	MLKEM  []byte `json:"mlkem"`
}

// generateKeyMaterial generates raw private/secret key bytes and optional public key bytes.
func generateKeyMaterial(alg string) (secretMaterial []byte, publicKey []byte, err error) {
	switch alg {
	case AlgAES256GCM, AlgChaCha20Poly1305, AlgHMACSHA256:
		key := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			return nil, nil, err
		}
		return key, nil, nil

	case AlgEd25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return priv, pub, nil

	case AlgECDSAP256:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		privDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, nil, err
		}
		pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, nil, err
		}
		return privDER, pubDER, nil

	case AlgECDSAP384:
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		privDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, nil, err
		}
		pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, nil, err
		}
		return privDER, pubDER, nil

	case AlgRSA2048:
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, err
		}
		privDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, nil, err
		}
		pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, nil, err
		}
		return privDER, pubDER, nil

	case AlgRSA4096:
		priv, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, nil, err
		}
		privDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, nil, err
		}
		pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, nil, err
		}
		return privDER, pubDER, nil

	case AlgMLKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, err
		}
		return dk.Bytes(), dk.EncapsulationKey().Bytes(), nil

	case AlgMLKEM1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, err
		}
		return dk.Bytes(), dk.EncapsulationKey().Bytes(), nil

	case AlgX25519MLKEM768:
		xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, err
		}
		privBytes, err := json.Marshal(hybridKEMKey{
			X25519: xPriv.Bytes(),
			MLKEM:  dk.Bytes(),
		})
		if err != nil {
			return nil, nil, err
		}
		pubBytes, err := json.Marshal(hybridKEMKey{
			X25519: xPriv.PublicKey().Bytes(),
			MLKEM:  dk.EncapsulationKey().Bytes(),
		})
		if err != nil {
			return nil, nil, err
		}
		return privBytes, pubBytes, nil

	case AlgMLDSA65:
		pub, priv, err := mldsa65.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		privBytes, err := priv.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		pubBytes, err := pub.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		return privBytes, pubBytes, nil

	case AlgMLDSA87:
		pub, priv, err := mldsa87.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		privBytes, err := priv.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		pubBytes, err := pub.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		return privBytes, pubBytes, nil

	default:
		return nil, nil, fmt.Errorf("kms: unsupported algorithm %q", alg)
	}
}

func encryptAESGCM(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func decryptAESGCM(key, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("kms: ciphertext too short")
	}
	return gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], aad)
}

func encryptWithMaterial(alg string, material, pubKey, plaintext, aad []byte) ([]byte, error) {
	switch alg {
	case AlgAES256GCM:
		return encryptAESGCM(material, plaintext, aad)

	case AlgChaCha20Poly1305:
		aead, err := chacha20poly1305.New(material)
		if err != nil {
			return nil, err
		}
		nonce := make([]byte, aead.NonceSize())
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return nil, err
		}
		return aead.Seal(nonce, nonce, plaintext, aad), nil

	case AlgRSA2048, AlgRSA4096:
		parsed, err := x509.ParsePKIXPublicKey(pubKey)
		if err != nil {
			return nil, err
		}
		rsaPub, ok := parsed.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("kms: invalid RSA public key")
		}
		// Standard PKCS#1 v2.2 RSA-OAEP-SHA256 with empty (nil) OAEP label for interoperability
		return rsa.EncryptOAEP(sha256.New(), rand.Reader, rsaPub, plaintext, nil)

	case AlgMLKEM768, AlgMLKEM1024, AlgX25519MLKEM768:
		// KEM-DEM hybrid encryption: encapsulate a fresh shared secret, then AES-256-GCM encrypt plaintext
		kemCT, ss, err := encapsulateWithPubKey(alg, pubKey)
		if err != nil {
			return nil, err
		}
		demKey := sha256.Sum256(append([]byte("cryptkeeper:kem-dem:v1:"), ss...))
		demCT, err := encryptAESGCM(demKey[:], plaintext, aad)
		if err != nil {
			return nil, err
		}
		return json.Marshal(struct {
			KEM []byte `json:"kem"`
			DEM []byte `json:"dem"`
		}{KEM: kemCT, DEM: demCT})

	default:
		return nil, fmt.Errorf("kms: algorithm %s does not support encryption", alg)
	}
}

func decryptWithMaterial(alg string, material, ciphertext, aad []byte) ([]byte, error) {
	switch alg {
	case AlgAES256GCM:
		return decryptAESGCM(material, ciphertext, aad)

	case AlgChaCha20Poly1305:
		aead, err := chacha20poly1305.New(material)
		if err != nil {
			return nil, err
		}
		ns := aead.NonceSize()
		if len(ciphertext) < ns {
			return nil, errors.New("kms: ciphertext too short")
		}
		return aead.Open(nil, ciphertext[:ns], ciphertext[ns:], aad)

	case AlgRSA2048, AlgRSA4096:
		parsed, err := x509.ParsePKCS8PrivateKey(material)
		if err != nil {
			return nil, err
		}
		rsaPriv, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("kms: invalid RSA private key")
		}
		// Standard PKCS#1 v2.2 RSA-OAEP-SHA256 with empty (nil) OAEP label for interoperability
		return rsa.DecryptOAEP(sha256.New(), rand.Reader, rsaPriv, ciphertext, nil)

	case AlgMLKEM768, AlgMLKEM1024, AlgX25519MLKEM768:
		var env struct {
			KEM []byte `json:"kem"`
			DEM []byte `json:"dem"`
		}
		if err := json.Unmarshal(ciphertext, &env); err != nil {
			return nil, fmt.Errorf("kms: invalid KEM-DEM envelope: %w", err)
		}
		ss, err := decapsulateWithMaterial(alg, material, env.KEM)
		if err != nil {
			return nil, err
		}
		demKey := sha256.Sum256(append([]byte("cryptkeeper:kem-dem:v1:"), ss...))
		return decryptAESGCM(demKey[:], env.DEM, aad)

	default:
		return nil, fmt.Errorf("kms: algorithm %s does not support decryption", alg)
	}
}

func encapsulateWithPubKey(alg string, pubKey []byte) (ciphertext []byte, sharedSecret []byte, err error) {
	switch alg {
	case AlgMLKEM768:
		ek, err := mlkem.NewEncapsulationKey768(pubKey)
		if err != nil {
			return nil, nil, err
		}
		ss, ct := ek.Encapsulate()
		return ct, ss, nil

	case AlgMLKEM1024:
		ek, err := mlkem.NewEncapsulationKey1024(pubKey)
		if err != nil {
			return nil, nil, err
		}
		ss, ct := ek.Encapsulate()
		return ct, ss, nil

	case AlgX25519MLKEM768:
		var hpub hybridKEMKey
		if err := json.Unmarshal(pubKey, &hpub); err != nil {
			return nil, nil, err
		}
		remoteX, err := ecdh.X25519().NewPublicKey(hpub.X25519)
		if err != nil {
			return nil, nil, err
		}
		ephX, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		xSS, err := ephX.ECDH(remoteX)
		if err != nil {
			return nil, nil, err
		}
		ek, err := mlkem.NewEncapsulationKey768(hpub.MLKEM)
		if err != nil {
			return nil, nil, err
		}
		pqSS, pqCT := ek.Encapsulate()

		// Combine ML-KEM-768 + X25519 using the standardized IETF X-Wing combiner
		// binding ssM || ssX || ctX || pkX || XWingLabel into SHA3-256
		ctX := ephX.PublicKey().Bytes()
		combinedSS := xWingCombiner(pqSS, xSS, ctX, hpub.X25519)

		ctBytes, err := json.Marshal(hybridKEMKey{
			X25519: ctX,
			MLKEM:  pqCT,
		})
		if err != nil {
			return nil, nil, err
		}
		return ctBytes, combinedSS, nil

	default:
		return nil, nil, fmt.Errorf("kms: algorithm %s does not support KEM encapsulation", alg)
	}
}

func decapsulateWithMaterial(alg string, material, ciphertext []byte) ([]byte, error) {
	switch alg {
	case AlgMLKEM768:
		dk, err := mlkem.NewDecapsulationKey768(material)
		if err != nil {
			return nil, err
		}
		return dk.Decapsulate(ciphertext)

	case AlgMLKEM1024:
		dk, err := mlkem.NewDecapsulationKey1024(material)
		if err != nil {
			return nil, err
		}
		return dk.Decapsulate(ciphertext)

	case AlgX25519MLKEM768:
		var hpriv, hct hybridKEMKey
		if err := json.Unmarshal(material, &hpriv); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(ciphertext, &hct); err != nil {
			return nil, err
		}
		xPriv, err := ecdh.X25519().NewPrivateKey(hpriv.X25519)
		if err != nil {
			return nil, err
		}
		ephPub, err := ecdh.X25519().NewPublicKey(hct.X25519)
		if err != nil {
			return nil, err
		}
		xSS, err := xPriv.ECDH(ephPub)
		if err != nil {
			return nil, err
		}
		dk, err := mlkem.NewDecapsulationKey768(hpriv.MLKEM)
		if err != nil {
			return nil, err
		}
		pqSS, err := dk.Decapsulate(hct.MLKEM)
		if err != nil {
			return nil, err
		}
		return xWingCombiner(pqSS, xSS, hct.X25519, xPriv.PublicKey().Bytes()), nil

	default:
		return nil, fmt.Errorf("kms: algorithm %s does not support KEM decapsulation", alg)
	}
}

func signWithMaterial(alg string, material, message []byte) ([]byte, error) {
	switch alg {
	case AlgHMACSHA256:
		mac := hmac.New(sha256.New, material)
		mac.Write(message)
		return mac.Sum(nil), nil

	case AlgEd25519:
		return ed25519.Sign(ed25519.PrivateKey(material), message), nil

	case AlgECDSAP256:
		parsed, err := x509.ParsePKCS8PrivateKey(material)
		if err != nil {
			return nil, err
		}
		ecPriv, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("kms: invalid ECDSA private key")
		}
		digest := sha256.Sum256(message)
		return ecdsa.SignASN1(rand.Reader, ecPriv, digest[:])

	case AlgECDSAP384:
		parsed, err := x509.ParsePKCS8PrivateKey(material)
		if err != nil {
			return nil, err
		}
		ecPriv, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("kms: invalid ECDSA private key")
		}
		digest := sha512.Sum384(message)
		return ecdsa.SignASN1(rand.Reader, ecPriv, digest[:])

	case AlgRSA2048, AlgRSA4096:
		parsed, err := x509.ParsePKCS8PrivateKey(material)
		if err != nil {
			return nil, err
		}
		rsaPriv, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("kms: invalid RSA private key")
		}
		digest := sha256.Sum256(message)
		return rsa.SignPSS(rand.Reader, rsaPriv, crypto.SHA256, digest[:], nil)

	case AlgMLDSA65:
		var priv mldsa65.PrivateKey
		if err := priv.UnmarshalBinary(material); err != nil {
			return nil, err
		}
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(&priv, message, nil, false, sig); err != nil {
			return nil, err
		}
		return sig, nil

	case AlgMLDSA87:
		var priv mldsa87.PrivateKey
		if err := priv.UnmarshalBinary(material); err != nil {
			return nil, err
		}
		sig := make([]byte, mldsa87.SignatureSize)
		if err := mldsa87.SignTo(&priv, message, nil, false, sig); err != nil {
			return nil, err
		}
		return sig, nil

	default:
		return nil, fmt.Errorf("kms: algorithm %s does not support signing", alg)
	}
}

func verifyWithMaterial(alg string, material, pubKey, message, signature []byte) (bool, error) {
	switch alg {
	case AlgHMACSHA256:
		mac := hmac.New(sha256.New, material)
		mac.Write(message)
		return hmac.Equal(mac.Sum(nil), signature), nil

	case AlgEd25519:
		return ed25519.Verify(ed25519.PublicKey(pubKey), message, signature), nil

	case AlgECDSAP256:
		parsed, err := x509.ParsePKIXPublicKey(pubKey)
		if err != nil {
			return false, err
		}
		ecPub, ok := parsed.(*ecdsa.PublicKey)
		if !ok {
			return false, errors.New("kms: invalid ECDSA public key")
		}
		digest := sha256.Sum256(message)
		return ecdsa.VerifyASN1(ecPub, digest[:], signature), nil

	case AlgECDSAP384:
		parsed, err := x509.ParsePKIXPublicKey(pubKey)
		if err != nil {
			return false, err
		}
		ecPub, ok := parsed.(*ecdsa.PublicKey)
		if !ok {
			return false, errors.New("kms: invalid ECDSA public key")
		}
		digest := sha512.Sum384(message)
		return ecdsa.VerifyASN1(ecPub, digest[:], signature), nil

	case AlgRSA2048, AlgRSA4096:
		parsed, err := x509.ParsePKIXPublicKey(pubKey)
		if err != nil {
			return false, err
		}
		rsaPub, ok := parsed.(*rsa.PublicKey)
		if !ok {
			return false, errors.New("kms: invalid RSA public key")
		}
		digest := sha256.Sum256(message)
		err = rsa.VerifyPSS(rsaPub, crypto.SHA256, digest[:], signature, nil)
		return err == nil, nil

	case AlgMLDSA65:
		var pub mldsa65.PublicKey
		if err := pub.UnmarshalBinary(pubKey); err != nil {
			return false, err
		}
		return mldsa65.Verify(&pub, message, nil, signature), nil

	case AlgMLDSA87:
		var pub mldsa87.PublicKey
		if err := pub.UnmarshalBinary(pubKey); err != nil {
			return false, err
		}
		return mldsa87.Verify(&pub, message, nil, signature), nil

	default:
		return false, fmt.Errorf("kms: algorithm %s does not support signature verification", alg)
	}
}
