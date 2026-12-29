package kms

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
)

// SignParams carries explicit KMIP/PKCS#11 Cryptographic Parameters for Sign & Verify.
type SignParams struct {
	Hash       string // "SHA-256", "SHA-384", "SHA-512", "NONE", or "" (algorithm default)
	Padding    string // "PKCS1v15", "PSS", or "" (algorithm default)
	SaltLength int    // PSS salt length; 0 means hash length (rsa.PSSSaltLengthEqualsHash)
	PreHashed  bool   // true when input is already a digest (KMIP DigestedData)
}

// CipherParams carries explicit KMIP/PKCS#11 Cryptographic Parameters for raw Encrypt & Decrypt.
type CipherParams struct {
	Mode    string // "GCM", "CBC", "OAEP"
	Padding string // "PKCS5", "OAEP", ""
	Hash    string // "SHA-256", "SHA-384", "SHA-512"
	IV      []byte // Nonce/IV (optional on GCM encrypt; required on GCM decrypt and CBC)
	AAD     []byte // Additional Authenticated Data (GCM)
	TagLen  int    // Auth tag length in bytes for GCM (default 16)
}

func resolveHash(name string) (crypto.Hash, func() hash.Hash, error) {
	switch name {
	case "SHA-256":
		return crypto.SHA256, sha256.New, nil
	case "SHA-384":
		return crypto.SHA384, sha512.New384, nil
	case "SHA-512":
		return crypto.SHA512, sha512.New, nil
	case "NONE":
		return crypto.Hash(0), nil, nil
	default:
		return 0, nil, fmt.Errorf("kms: unsupported hash algorithm %q", name)
	}
}

func computeDigest(hashName string, data []byte, preHashed bool) (crypto.Hash, []byte, error) {
	hID, newH, err := resolveHash(hashName)
	if err != nil {
		return 0, nil, err
	}
	if hID == crypto.Hash(0) || preHashed {
		return hID, data, nil
	}
	h := newH()
	h.Write(data)
	return hID, h.Sum(nil), nil
}

// SignWithParams signs data using explicit KMIP/PKCS#11 cryptographic parameters.
func (s *Service) SignWithParams(idOrName string, data []byte, params SignParams) ([]byte, int, error) {
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return nil, 0, err
	}
	if key.State != models.KeyStateActive {
		return nil, 0, fmt.Errorf("%w: state is %s", ErrKeyNotActive, key.State)
	}
	ver, err := st.GetVersion(key.ID, key.CurrentVersion)
	if err != nil {
		return nil, 0, err
	}
	mat, err := s.unwrapMaterial(key.BackendID, key.ID, ver.Version, ver.EncryptedMaterial)
	if err != nil {
		return nil, 0, err
	}
	sig, err := signWithParamsMaterial(key.Algorithm, mat, data, params)
	return sig, ver.Version, err
}

// VerifyWithParams verifies a signature using explicit KMIP/PKCS#11 cryptographic parameters.
func (s *Service) VerifyWithParams(idOrName string, data, signature []byte, version int, params SignParams) (bool, error) {
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return false, err
	}
	if key.State == models.KeyStateDestroyed {
		return false, ErrKeyDestroyed
	}
	if version <= 0 {
		version = key.CurrentVersion
	}
	ver, err := st.GetVersion(key.ID, version)
	if err != nil {
		return false, err
	}
	mat, err := s.unwrapMaterial(key.BackendID, key.ID, ver.Version, ver.EncryptedMaterial)
	if err != nil {
		return false, err
	}
	return verifyWithParamsMaterial(key.Algorithm, mat, ver.PublicKey, data, signature, params)
}

func signWithParamsMaterial(alg string, material, data []byte, params SignParams) ([]byte, error) {
	switch alg {
	case AlgRSA2048, AlgRSA4096:
		parsed, err := x509.ParsePKCS8PrivateKey(material)
		if err != nil {
			return nil, err
		}
		rsaPriv, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("kms: invalid RSA private key")
		}
		padding := params.Padding
		if padding == "" {
			padding = "PSS"
		}
		hashName := params.Hash
		if hashName == "" {
			if params.PreHashed && padding == "PKCS1v15" {
				hashName = "NONE"
			} else {
				hashName = "SHA-256"
			}
		}
		hID, digest, err := computeDigest(hashName, data, params.PreHashed)
		if err != nil {
			return nil, err
		}
		switch padding {
		case "PKCS1v15":
			return rsa.SignPKCS1v15(rand.Reader, rsaPriv, hID, digest)
		case "PSS":
			if hID == crypto.Hash(0) {
				return nil, errors.New("kms: RSA-PSS requires a hash algorithm")
			}
			saltLen := rsa.PSSSaltLengthEqualsHash
			if params.SaltLength > 0 {
				saltLen = params.SaltLength
			}
			return rsa.SignPSS(rand.Reader, rsaPriv, hID, digest, &rsa.PSSOptions{SaltLength: saltLen, Hash: hID})
		default:
			return nil, fmt.Errorf("kms: unsupported RSA padding %q", padding)
		}

	case AlgECDSAP256, AlgECDSAP384:
		parsed, err := x509.ParsePKCS8PrivateKey(material)
		if err != nil {
			return nil, err
		}
		ecPriv, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("kms: invalid ECDSA private key")
		}
		digest := data
		if !params.PreHashed {
			hashName := params.Hash
			if hashName == "" {
				if alg == AlgECDSAP384 {
					hashName = "SHA-384"
				} else {
					hashName = "SHA-256"
				}
			}
			_, digest, err = computeDigest(hashName, data, false)
			if err != nil {
				return nil, err
			}
		}
		return ecdsa.SignASN1(rand.Reader, ecPriv, digest)

	case AlgEd25519:
		return ed25519.Sign(ed25519.PrivateKey(material), data), nil

	case AlgMLDSA65:
		var priv mldsa65.PrivateKey
		if err := priv.UnmarshalBinary(material); err != nil {
			return nil, err
		}
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(&priv, data, nil, false, sig); err != nil {
			return nil, err
		}
		return sig, nil

	case AlgMLDSA87:
		var priv mldsa87.PrivateKey
		if err := priv.UnmarshalBinary(material); err != nil {
			return nil, err
		}
		sig := make([]byte, mldsa87.SignatureSize)
		if err := mldsa87.SignTo(&priv, data, nil, false, sig); err != nil {
			return nil, err
		}
		return sig, nil

	case AlgHMACSHA256:
		mac := hmac.New(sha256.New, material)
		mac.Write(data)
		return mac.Sum(nil), nil

	default:
		return nil, fmt.Errorf("kms: algorithm %s does not support signing", alg)
	}
}

func verifyWithParamsMaterial(alg string, material, pubKey, data, signature []byte, params SignParams) (bool, error) {
	switch alg {
	case AlgRSA2048, AlgRSA4096:
		parsed, err := x509.ParsePKIXPublicKey(pubKey)
		if err != nil {
			return false, err
		}
		rsaPub, ok := parsed.(*rsa.PublicKey)
		if !ok {
			return false, errors.New("kms: invalid RSA public key")
		}
		padding := params.Padding
		if padding == "" {
			padding = "PSS"
		}
		hashName := params.Hash
		if hashName == "" {
			if params.PreHashed && padding == "PKCS1v15" {
				hashName = "NONE"
			} else {
				hashName = "SHA-256"
			}
		}
		hID, digest, err := computeDigest(hashName, data, params.PreHashed)
		if err != nil {
			return false, err
		}
		switch padding {
		case "PKCS1v15":
			return rsa.VerifyPKCS1v15(rsaPub, hID, digest, signature) == nil, nil
		case "PSS":
			if hID == crypto.Hash(0) {
				return false, errors.New("kms: RSA-PSS requires a hash algorithm")
			}
			saltLen := rsa.PSSSaltLengthAuto
			if params.SaltLength > 0 {
				saltLen = params.SaltLength
			}
			return rsa.VerifyPSS(rsaPub, hID, digest, signature, &rsa.PSSOptions{SaltLength: saltLen, Hash: hID}) == nil, nil
		default:
			return false, fmt.Errorf("kms: unsupported RSA padding %q", padding)
		}

	case AlgECDSAP256, AlgECDSAP384:
		parsed, err := x509.ParsePKIXPublicKey(pubKey)
		if err != nil {
			return false, err
		}
		ecPub, ok := parsed.(*ecdsa.PublicKey)
		if !ok {
			return false, errors.New("kms: invalid ECDSA public key")
		}
		digest := data
		if !params.PreHashed {
			hashName := params.Hash
			if hashName == "" {
				if alg == AlgECDSAP384 {
					hashName = "SHA-384"
				} else {
					hashName = "SHA-256"
				}
			}
			_, digest, err = computeDigest(hashName, data, false)
			if err != nil {
				return false, err
			}
		}
		return ecdsa.VerifyASN1(ecPub, digest, signature), nil

	case AlgEd25519:
		return ed25519.Verify(ed25519.PublicKey(pubKey), data, signature), nil

	case AlgMLDSA65:
		var pub mldsa65.PublicKey
		if err := pub.UnmarshalBinary(pubKey); err != nil {
			return false, err
		}
		return mldsa65.Verify(&pub, data, nil, signature), nil

	case AlgMLDSA87:
		var pub mldsa87.PublicKey
		if err := pub.UnmarshalBinary(pubKey); err != nil {
			return false, err
		}
		return mldsa87.Verify(&pub, data, nil, signature), nil

	case AlgHMACSHA256:
		mac := hmac.New(sha256.New, material)
		mac.Write(data)
		return hmac.Equal(mac.Sum(nil), signature), nil

	default:
		return false, fmt.Errorf("kms: algorithm %s does not support signature verification", alg)
	}
}

// EncryptRaw performs standard raw symmetric/asymmetric encryption honoring KMIP CryptographicParameters.
// For AES-GCM, ciphertext, iv, and auth tag are returned separately (OASIS KMIP §4.31).
func (s *Service) EncryptRaw(idOrName string, plaintext []byte, params CipherParams) (ciphertext, iv, tag []byte, version int, err error) {
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	if key.State != models.KeyStateActive {
		return nil, nil, nil, 0, fmt.Errorf("%w: state is %s", ErrKeyNotActive, key.State)
	}
	ver, err := st.GetVersion(key.ID, key.CurrentVersion)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	mat, err := s.unwrapMaterial(key.BackendID, key.ID, ver.Version, ver.EncryptedMaterial)
	if err != nil {
		return nil, nil, nil, 0, err
	}

	switch key.Algorithm {
	case AlgAES256GCM:
		block, err := aes.NewCipher(mat)
		if err != nil {
			return nil, nil, nil, 0, err
		}
		switch params.Mode {
		case "GCM", "":
			tagLen := params.TagLen
			if tagLen == 0 {
				tagLen = 16
			}
			if tagLen < 12 || tagLen > 16 {
				return nil, nil, nil, 0, fmt.Errorf("kms: unsupported GCM tag length %d", tagLen)
			}
			nonce := params.IV
			if len(nonce) == 0 {
				nonce = make([]byte, 12)
				if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
					return nil, nil, nil, 0, err
				}
			}
			var aead cipher.AEAD
			if len(nonce) == 12 {
				aead, err = cipher.NewGCMWithTagSize(block, tagLen)
			} else {
				aead, err = cipher.NewGCMWithNonceSize(block, len(nonce))
				tagLen = aead.Overhead()
			}
			if err != nil {
				return nil, nil, nil, 0, err
			}
			sealed := aead.Seal(nil, nonce, plaintext, params.AAD)
			ctLen := len(sealed) - tagLen
			return sealed[:ctLen], nonce, sealed[ctLen:], ver.Version, nil

		case "CBC":
			if len(params.IV) != aes.BlockSize {
				return nil, nil, nil, 0, fmt.Errorf("kms: AES-CBC requires a 16-byte IV, got %d", len(params.IV))
			}
			padded := pkcs7Pad(plaintext, aes.BlockSize)
			out := make([]byte, len(padded))
			cipher.NewCBCEncrypter(block, params.IV).CryptBlocks(out, padded)
			return out, params.IV, nil, ver.Version, nil

		default:
			return nil, nil, nil, 0, fmt.Errorf("kms: unsupported AES mode %q", params.Mode)
		}

	case AlgRSA2048, AlgRSA4096:
		parsed, err := x509.ParsePKIXPublicKey(ver.PublicKey)
		if err != nil {
			return nil, nil, nil, 0, err
		}
		rsaPub, ok := parsed.(*rsa.PublicKey)
		if !ok {
			return nil, nil, nil, 0, errors.New("kms: invalid RSA public key")
		}
		hashName := params.Hash
		if hashName == "" {
			hashName = "SHA-256"
		}
		_, newH, err := resolveHash(hashName)
		if err != nil || newH == nil {
			return nil, nil, nil, 0, fmt.Errorf("kms: invalid OAEP hash %q", hashName)
		}
		ct, err := rsa.EncryptOAEP(newH(), rand.Reader, rsaPub, plaintext, nil)
		return ct, nil, nil, ver.Version, err

	default:
		return nil, nil, nil, 0, fmt.Errorf("kms: algorithm %s does not support raw parameterized encryption", key.Algorithm)
	}
}

// DecryptRaw performs standard raw symmetric/asymmetric decryption honoring KMIP CryptographicParameters.
func (s *Service) DecryptRaw(idOrName string, ciphertext, iv, tag []byte, params CipherParams) ([]byte, error) {
	key, st, err := s.findKeyAndStore(idOrName)
	if err != nil {
		return nil, err
	}
	if key.State == models.KeyStateDestroyed {
		return nil, ErrKeyDestroyed
	}
	ver, err := st.GetVersion(key.ID, key.CurrentVersion)
	if err != nil {
		return nil, err
	}
	mat, err := s.unwrapMaterial(key.BackendID, key.ID, ver.Version, ver.EncryptedMaterial)
	if err != nil {
		return nil, err
	}

	switch key.Algorithm {
	case AlgAES256GCM:
		block, err := aes.NewCipher(mat)
		if err != nil {
			return nil, err
		}
		switch params.Mode {
		case "GCM", "":
			if len(iv) == 0 {
				return nil, errors.New("kms: AES-GCM decrypt requires IV")
			}
			tagLen := len(tag)
			if tagLen == 0 {
				tagLen = 16
			}
			if tagLen < 12 || tagLen > 16 {
				return nil, fmt.Errorf("kms: unsupported GCM tag length %d", tagLen)
			}
			var aead cipher.AEAD
			if len(iv) == 12 {
				aead, err = cipher.NewGCMWithTagSize(block, tagLen)
			} else {
				aead, err = cipher.NewGCMWithNonceSize(block, len(iv))
			}
			if err != nil {
				return nil, err
			}
			combined := make([]byte, 0, len(ciphertext)+len(tag))
			combined = append(combined, ciphertext...)
			combined = append(combined, tag...)
			return aead.Open(nil, iv, combined, params.AAD)

		case "CBC":
			if len(iv) != aes.BlockSize {
				return nil, fmt.Errorf("kms: AES-CBC requires a 16-byte IV, got %d", len(iv))
			}
			if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
				return nil, errors.New("kms: AES-CBC ciphertext length is not a multiple of block size")
			}
			out := make([]byte, len(ciphertext))
			cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ciphertext)
			return pkcs7Unpad(out, aes.BlockSize)

		default:
			return nil, fmt.Errorf("kms: unsupported AES mode %q", params.Mode)
		}

	case AlgRSA2048, AlgRSA4096:
		parsed, err := x509.ParsePKCS8PrivateKey(mat)
		if err != nil {
			return nil, err
		}
		rsaPriv, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("kms: invalid RSA private key")
		}
		hashName := params.Hash
		if hashName == "" {
			hashName = "SHA-256"
		}
		_, newH, err := resolveHash(hashName)
		if err != nil || newH == nil {
			return nil, fmt.Errorf("kms: invalid OAEP hash %q", hashName)
		}
		return rsa.DecryptOAEP(newH(), rand.Reader, rsaPriv, ciphertext, nil)

	default:
		return nil, fmt.Errorf("kms: algorithm %s does not support raw parameterized decryption", key.Algorithm)
	}
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	return append(append([]byte(nil), data...), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("kms: invalid PKCS#7 padded data")
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New("kms: invalid PKCS#7 padding")
	}
	for i := len(data) - padLen; i < len(data); i++ {
		if int(data[i]) != padLen {
			return nil, errors.New("kms: invalid PKCS#7 padding")
		}
	}
	return data[:len(data)-padLen], nil
}
