package crypt

import (
	"crypto/rand"
	"errors"
	"fmt"
)

// Pure-Go Shamir Secret Sharing over GF(2^8) using AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b).
// Each share has length len(secret)+1 where the last byte is the non-zero x-coordinate (1..255).

// Split divides secret into `parts` shares such that any `threshold` shares reconstruct secret.
func SplitSecret(secret []byte, parts, threshold int) ([][]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("shamir: secret cannot be empty")
	}
	if parts < threshold {
		return nil, errors.New("shamir: parts cannot be less than threshold")
	}
	if parts > 255 {
		return nil, errors.New("shamir: parts cannot exceed 255")
	}
	if threshold < 2 {
		return nil, errors.New("shamir: threshold must be at least 2")
	}

	// Generate distinct x-coordinates 1..parts
	shares := make([][]byte, parts)
	for i := range shares {
		shares[i] = make([]byte, len(secret)+1)
		shares[i][len(secret)] = byte(i + 1)
	}

	coeffs := make([]byte, threshold)
	for byteIdx, secretByte := range secret {
		coeffs[0] = secretByte
		if _, err := rand.Read(coeffs[1:]); err != nil {
			return nil, fmt.Errorf("shamir: random coefficients: %w", err)
		}
		for i := 0; i < parts; i++ {
			x := shares[i][len(secret)]
			shares[i][byteIdx] = gfEval(coeffs, x)
		}
	}
	return shares, nil
}

// CombineShares reconstructs the original secret from at least `threshold` shares using Lagrange interpolation at x=0.
func CombineShares(shares [][]byte) ([]byte, error) {
	if len(shares) < 2 {
		return nil, errors.New("shamir: at least 2 shares are required")
	}
	shareLen := len(shares[0])
	if shareLen < 2 {
		return nil, errors.New("shamir: invalid share length")
	}

	secretLen := shareLen - 1
	xCoords := make([]byte, len(shares))
	seen := make(map[byte]bool, len(shares))
	for i, s := range shares {
		if len(s) != shareLen {
			return nil, errors.New("shamir: all shares must have the same length")
		}
		x := s[secretLen]
		if x == 0 {
			return nil, errors.New("shamir: invalid zero x-coordinate")
		}
		if seen[x] {
			return nil, errors.New("shamir: duplicate share provided")
		}
		seen[x] = true
		xCoords[i] = x
	}

	secret := make([]byte, secretLen)
	for byteIdx := 0; byteIdx < secretLen; byteIdx++ {
		var val byte
		for i := range shares {
			yi := shares[i][byteIdx]
			if yi == 0 {
				continue
			}
			var basis byte = 1
			for j := range shares {
				if i == j {
					continue
				}
				// Lagrange basis at x=0: x_j / (x_j ^ x_i) in GF(256)
				num := xCoords[j]
				den := xCoords[j] ^ xCoords[i]
				basis = gfMul(basis, gfDiv(num, den))
			}
			val ^= gfMul(yi, basis)
		}
		secret[byteIdx] = val
	}
	return secret, nil
}

func gfEval(coeffs []byte, x byte) byte {
	// Horner's method in GF(256)
	var acc byte
	for i := len(coeffs) - 1; i >= 0; i-- {
		acc = gfMul(acc, x) ^ coeffs[i]
	}
	return acc
}

func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		hiBit := a & 0x80
		a <<= 1
		if hiBit != 0 {
			a ^= 0x1b // x^8 + x^4 + x^3 + x + 1
		}
		b >>= 1
	}
	return p
}

func gfPow(a byte, exp int) byte {
	var res byte = 1
	base := a
	for exp > 0 {
		if exp&1 != 0 {
			res = gfMul(res, base)
		}
		base = gfMul(base, base)
		exp >>= 1
	}
	return res
}

func gfDiv(a, b byte) byte {
	if a == 0 {
		return 0
	}
	// By Fermat's little theorem in GF(2^8), b^-1 = b^254
	return gfMul(a, gfPow(b, 254))
}
