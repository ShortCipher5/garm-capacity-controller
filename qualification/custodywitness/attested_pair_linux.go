//go:build linux

package custodywitness

import (
	"bytes"
	"crypto/ed25519"

	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
)

// VerifyAttestedPair accepts a single verifier-chosen challenge for an exact
// common scope, with distinct expected role keys and storage lineages. The
// verifier is responsible for challenge uniqueness, role key custody and a
// quiescent checkpoint; this function neither proves simultaneous reads nor
// compares the resulting pair with the retained independent witness.
func VerifyAttestedPair(controller, owner historyattestation.Signed, controllerPins, ownerPins historyattestation.Pins, controllerKey, ownerKey ed25519.PublicKey) (Pair, error) {
	if controllerPins.Scope != ownerPins.Scope || controllerPins.Challenge != ownerPins.Challenge ||
		controllerPins.Lineage == ownerPins.Lineage || bytes.Equal(controllerKey, ownerKey) {
		return Pair{}, ErrWitness
	}
	c, errC := controller.Verify(historyattestation.Controller, controllerPins, controllerKey)
	o, errO := owner.Verify(historyattestation.Owner, ownerPins, ownerKey)
	if errC != nil || errO != nil {
		return Pair{}, ErrWitness
	}
	return Pair{Controller: Cursor{Generation: c.Generation, Digest: c.Digest},
		Owner: Cursor{Generation: o.Generation, Digest: o.Digest}}, nil
}
