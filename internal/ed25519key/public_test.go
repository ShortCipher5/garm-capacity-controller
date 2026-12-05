package ed25519key

import (
	"crypto/ed25519"
	"testing"

	"filippo.io/edwards25519"
)

func TestValidPublicKey(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	identity := edwards25519.NewIdentityPoint()
	torsion, err := new(edwards25519.Point).SetBytes(make([]byte, ed25519.PublicKeySize))
	if err != nil || torsion.Equal(identity) == 1 || new(edwards25519.Point).MultByCofactor(torsion).Equal(identity) != 1 {
		t.Fatal("invalid small-order fixture")
	}
	generator := edwards25519.NewGeneratorPoint()
	mixed := new(edwards25519.Point).Add(generator, torsion)
	if mixed.Equal(generator) == 1 || new(edwards25519.Point).MultByCofactor(mixed).Equal(identity) == 1 {
		t.Fatal("invalid mixed-order fixture")
	}
	noncanonicalIdentity := identity.Bytes()
	noncanonicalIdentity[31] |= 0x80

	for _, tc := range []struct {
		name string
		key  []byte
		want bool
	}{
		{"deterministic Ed25519 key", key, true},
		{"canonical generator", generator.Bytes(), true},
		{"wrong length", key[:31], false},
		{"identity", identity.Bytes(), false},
		{"noncanonical identity", noncanonicalIdentity, false},
		{"small order", torsion.Bytes(), false},
		{"mixed order", mixed.Bytes(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidPublicKey(tc.key); got != tc.want {
				t.Fatalf("ValidPublicKey = %v, want %v", got, tc.want)
			}
		})
	}
}
