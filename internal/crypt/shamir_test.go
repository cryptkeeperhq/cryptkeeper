package crypt

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestShamirSplitAndCombine(t *testing.T) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}

	shares, err := SplitSecret(secret, 5, 3)
	if err != nil {
		t.Fatalf("SplitSecret: %v", err)
	}
	if len(shares) != 5 {
		t.Fatalf("expected 5 shares, got %d", len(shares))
	}

	// Any 3 shares must reconstruct the exact 32-byte secret
	subsets := [][][]byte{
		{shares[0], shares[1], shares[2]},
		{shares[0], shares[2], shares[4]},
		{shares[1], shares[3], shares[4]},
		shares, // all 5 shares
	}
	for i, sub := range subsets {
		got, err := CombineShares(sub)
		if err != nil {
			t.Fatalf("subset %d CombineShares: %v", i, err)
		}
		if !bytes.Equal(got, secret) {
			t.Fatalf("subset %d mismatch: got %x want %x", i, got, secret)
		}
	}

	// Fewer than threshold (2 shares) must NOT reconstruct the secret
	got2, err := CombineShares([][]byte{shares[0], shares[1]})
	if err != nil {
		t.Fatalf("CombineShares(2): %v", err)
	}
	if bytes.Equal(got2, secret) {
		t.Fatal("2 shares should not reconstruct a threshold-3 secret")
	}
}
