package kms

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"testing"
)

func TestCryptoInteropFixes(t *testing.T) {
	// 1. ECDSA P-384 must sign SHA-384 digest (standard pairing)
	priv384, pub384, err := generateKeyMaterial(AlgECDSAP384)
	if err != nil {
		t.Fatalf("generateKeyMaterial(P-384): %v", err)
	}
	msg := []byte("verify P-384 uses SHA-384")
	sig, err := signWithMaterial(AlgECDSAP384, priv384, msg)
	if err != nil {
		t.Fatalf("signWithMaterial(P-384): %v", err)
	}
	parsedPub, _ := x509.ParsePKIXPublicKey(pub384)
	d384 := sha512.Sum384(msg)
	if !ecdsa.VerifyASN1(parsedPub.(*ecdsa.PublicKey), d384[:], sig) {
		t.Fatal("ECDSA P-384 signature did not verify against SHA-384 digest")
	}
	ok, err := verifyWithMaterial(AlgECDSAP384, priv384, pub384, msg, sig)
	if err != nil || !ok {
		t.Fatalf("verifyWithMaterial(P-384) failed: ok=%v err=%v", ok, err)
	}

	// 2. RSA-OAEP must use nil OAEP label for standard PKCS#1 v2.2 interoperability
	rsaPrivBytes, rsaPubBytes, err := generateKeyMaterial(AlgRSA2048)
	if err != nil {
		t.Fatalf("generateKeyMaterial(RSA-2048): %v", err)
	}
	pt := []byte("hello standard RSA-OAEP")
	ct, err := encryptWithMaterial(AlgRSA2048, rsaPrivBytes, rsaPubBytes, pt, []byte("ignored-aad"))
	if err != nil {
		t.Fatalf("encryptWithMaterial(RSA-2048): %v", err)
	}
	parsedRSA, _ := x509.ParsePKCS8PrivateKey(rsaPrivBytes)
	decStd, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, parsedRSA.(*rsa.PrivateKey), ct, nil)
	if err != nil || !bytes.Equal(decStd, pt) {
		t.Fatalf("RSA-OAEP ciphertext failed standard nil-label decryption: err=%v", err)
	}

	// 3. X25519-ML-KEM-768 uses X-Wing combiner binding ctX and pkX
	hPriv, hPub, err := generateKeyMaterial(AlgX25519MLKEM768)
	if err != nil {
		t.Fatalf("generateKeyMaterial(X-Wing): %v", err)
	}
	kemCT, ssEnc, err := encapsulateWithPubKey(AlgX25519MLKEM768, hPub)
	if err != nil {
		t.Fatalf("encapsulateWithPubKey(X-Wing): %v", err)
	}
	ssDec, err := decapsulateWithMaterial(AlgX25519MLKEM768, hPriv, kemCT)
	if err != nil {
		t.Fatalf("decapsulateWithMaterial(X-Wing): %v", err)
	}
	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatal("X-Wing encapsulate/decapsulate shared secret mismatch")
	}
	// Verify combiner binds ctX into SHA3-256
	ss1 := xWingCombiner([]byte("m"), []byte("x"), []byte("ct1"), []byte("pk"))
	ss2 := xWingCombiner([]byte("m"), []byte("x"), []byte("ct2"), []byte("pk"))
	if bytes.Equal(ss1, ss2) {
		t.Fatal("X-Wing combiner must bind ctX into output")
	}
}
