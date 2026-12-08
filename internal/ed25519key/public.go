// Package ed25519key validates independently enrolled Ed25519 public keys.
// It does not generate keys, verify signatures or confer signer authority.
package ed25519key

import (
	"bytes"
	"crypto/ed25519"

	"filippo.io/edwards25519"
)

// ValidPublicKey reports whether key is a canonical nonidentity point in the
// prime-order subgroup. Callers still own role pinning and signature verification.
func ValidPublicKey(key []byte) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	point, err := new(edwards25519.Point).SetBytes(key)
	if err != nil || !bytes.Equal(point.Bytes(), key) || point.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return false
	}

	// Cofactor clearing removes any small-order component. Undoing the
	// multiplication in the prime-order subgroup recovers exactly the
	// prime-order component; it equals the original point only when no
	// torsion component was present.
	eightBytes := [32]byte{8}
	eight, err := edwards25519.NewScalar().SetCanonicalBytes(eightBytes[:])
	if err != nil {
		return false
	}
	inverseEight := edwards25519.NewScalar().Invert(eight)
	cleared := new(edwards25519.Point).MultByCofactor(point)
	return new(edwards25519.Point).ScalarMult(inverseEight, cleared).Equal(point) == 1
}
