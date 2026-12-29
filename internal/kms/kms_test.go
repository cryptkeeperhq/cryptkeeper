package kms

import (
	"bytes"
	"testing"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
)

func newTestKMS(t *testing.T) (*Service, *wal.WAL) {
	t.Helper()
	w, err := wal.Open(t.TempDir(), wal.DeriveKey([]byte("test-master")))
	if err != nil {
		t.Fatalf("wal.Open: %v", err)
	}
	t.Cleanup(func() { w.Close() })

	svc, err := NewService(NewMemoryStore(), w, DeriveBarrierKey([]byte("test-master")))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, w
}

func TestClassicalAndPQCEncryptionAndRotation(t *testing.T) {
	svc, w := newTestKMS(t)

	algs := []string{
		AlgAES256GCM,
		AlgChaCha20Poly1305,
		AlgRSA2048,
		AlgMLKEM768,
		AlgMLKEM1024,
		AlgX25519MLKEM768,
	}

	plaintext := []byte("top-secret-quantum-safe-payload")
	aad := []byte("tenant:prod")

	for _, alg := range algs {
		t.Run(alg, func(t *testing.T) {
			key, err := svc.CreateKey(CreateKeyRequest{
				Name:      "enc-" + alg,
				Algorithm: alg,
				CreatedBy: "tester",
			})
			if err != nil {
				t.Fatalf("CreateKey(%s): %v", alg, err)
			}

			ctV1, v1, err := svc.Encrypt(key.ID, plaintext, aad)
			if err != nil || v1 != 1 {
				t.Fatalf("Encrypt(%s): v=%d err=%v", alg, v1, err)
			}

			// Rotate key to v2 and ensure v1 ciphertext still decrypts!
			rotated, err := svc.RotateKey(key.ID, "tester")
			if err != nil || rotated.CurrentVersion != 2 {
				t.Fatalf("RotateKey(%s): %v", alg, err)
			}

			pt1, err := svc.Decrypt(key.ID, ctV1, aad)
			if err != nil || !bytes.Equal(pt1, plaintext) {
				t.Fatalf("Decrypt v1(%s) mismatch: got=%q err=%v", alg, pt1, err)
			}

			ctV2, v2, err := svc.Encrypt(key.ID, plaintext, aad)
			if err != nil || v2 != 2 {
				t.Fatalf("Encrypt v2(%s): v=%d err=%v", alg, v2, err)
			}
			pt2, err := svc.Decrypt(key.ID, ctV2, aad)
			if err != nil || !bytes.Equal(pt2, plaintext) {
				t.Fatalf("Decrypt v2(%s) mismatch: got=%q err=%v", alg, pt2, err)
			}
		})
	}

	if res := w.Verify(); !res.Valid || res.RecordsChecked != uint64(len(algs)*2) {
		t.Fatalf("WAL verification failed: %+v", res)
	}
}

func TestPQCKEMEncapsulateDecapsulate(t *testing.T) {
	svc, _ := newTestKMS(t)

	for _, alg := range []string{AlgMLKEM768, AlgMLKEM1024, AlgX25519MLKEM768} {
		t.Run(alg, func(t *testing.T) {
			key, err := svc.CreateKey(CreateKeyRequest{Name: "kem-" + alg, Algorithm: alg})
			if err != nil {
				t.Fatalf("CreateKey: %v", err)
			}
			ct, ss1, ver, err := svc.Encapsulate(key.ID)
			if err != nil {
				t.Fatalf("Encapsulate: %v", err)
			}
			ss2, err := svc.Decapsulate(key.ID, ct, ver)
			if err != nil {
				t.Fatalf("Decapsulate: %v", err)
			}
			if !bytes.Equal(ss1, ss2) {
				t.Fatalf("shared secrets did not match for %s", alg)
			}
		})
	}
}

func TestClassicalAndPQCSignVerify(t *testing.T) {
	svc, _ := newTestKMS(t)

	algs := []string{
		AlgHMACSHA256,
		AlgEd25519,
		AlgECDSAP256,
		AlgECDSAP384,
		AlgRSA2048,
		AlgMLDSA65,
		AlgMLDSA87,
	}
	msg := []byte("sign this critical certificate request")

	for _, alg := range algs {
		t.Run(alg, func(t *testing.T) {
			key, err := svc.CreateKey(CreateKeyRequest{Name: "sig-" + alg, Algorithm: alg})
			if err != nil {
				t.Fatalf("CreateKey(%s): %v", alg, err)
			}
			sig, ver, err := svc.Sign(key.ID, msg)
			if err != nil {
				t.Fatalf("Sign(%s): %v", alg, err)
			}
			ok, err := svc.Verify(key.ID, msg, sig, ver)
			if err != nil || !ok {
				t.Fatalf("Verify(%s) expected true, got ok=%v err=%v", alg, ok, err)
			}
			okBad, _ := svc.Verify(key.ID, []byte("tampered"), sig, ver)
			if okBad {
				t.Fatalf("Verify(%s) accepted tampered message", alg)
			}
		})
	}
}

func TestKeyLifecycleStates(t *testing.T) {
	svc, _ := newTestKMS(t)

	key, err := svc.CreateKey(CreateKeyRequest{Name: "lifecycle-key", Algorithm: AlgAES256GCM})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	ct, _, err := svc.Encrypt(key.ID, []byte("hello"), nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Deactivate -> Encrypt must fail, Decrypt must still work
	if _, err := svc.SetKeyState(key.ID, models.KeyStateDeactivated, "admin"); err != nil {
		t.Fatalf("Deactivate: %v", err)
	}
	if _, _, err := svc.Encrypt(key.ID, []byte("hello"), nil); err == nil {
		t.Fatal("expected Encrypt to fail on Deactivated key")
	}
	if pt, err := svc.Decrypt(key.ID, ct, nil); err != nil || string(pt) != "hello" {
		t.Fatalf("expected Decrypt to succeed on Deactivated key, got %q err=%v", pt, err)
	}

	// Destroy -> material wiped, Decrypt must fail
	if _, err := svc.SetKeyState(key.ID, models.KeyStateDestroyed, "admin"); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := svc.Decrypt(key.ID, ct, nil); err == nil {
		t.Fatal("expected Decrypt to fail on Destroyed key")
	}
}
