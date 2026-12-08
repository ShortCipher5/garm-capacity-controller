//go:build linux

package custodywitness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
)

// HistoryReader measures and signs its own current store with its pinned role
// key. The verifier supplies the challenge; no signing key is passed here.
type HistoryReader func(context.Context, historyattestation.Pins) (historyattestation.Signed, error)

type Source struct {
	Lineage [32]byte
	Key     ed25519.PublicKey
	Read    HistoryReader
}

// CheckStableCheckpoint is an observation, never a lease or write authority.
// Both roles must return the same already enrolled pair twice, using a fresh
// challenge for each round. With monotonically advancing sources the reads
// overlap: C1 < O1 < C2 < O2. The custodian must still attest independent
// storage and exclude restores (including revert-and-return) during the check.
// A later mutation can invalidate the observation immediately.
func (w Witness) CheckStableCheckpoint(ctx context.Context, controller, owner Source) error {
	if ctx == nil || ctx.Err() != nil || controller.Read == nil || owner.Read == nil ||
		controller.Lineage == ([32]byte{}) || owner.Lineage == ([32]byte{}) || controller.Lineage == owner.Lineage ||
		len(controller.Key) != ed25519.PublicKeySize || len(owner.Key) != ed25519.PublicKeySize || bytes.Equal(controller.Key, owner.Key) {
		return ErrWitness
	}
	// Pin the enrollment before contacting either source. Don't hold custody's
	// filesystem lock across external I/O; check it again after the reads.
	var enrolled Pair
	if err := w.locked(func(root *os.Root, _ *os.File) error {
		var err error
		enrolled, err = w.read(root)
		return err
	}); err != nil {
		return ErrWitness
	}
	for range 2 {
		if ctx.Err() != nil {
			return ErrWitness
		}
		c := historyattestation.Pins{Scope: w.Scope, Lineage: controller.Lineage}
		if _, err := rand.Read(c.Challenge[:]); err != nil {
			return ErrWitness
		}
		o := historyattestation.Pins{Scope: w.Scope, Lineage: owner.Lineage, Challenge: c.Challenge}
		cs, err := controller.Read(ctx, c)
		if err != nil || ctx.Err() != nil {
			return ErrWitness
		}
		osig, err := owner.Read(ctx, o)
		if err != nil || ctx.Err() != nil {
			return ErrWitness
		}
		observed, err := VerifyAttestedPair(cs, osig, c, o, controller.Key, owner.Key)
		if err != nil || observed != enrolled {
			return ErrWitness
		}
	}
	if err := w.CheckExact(enrolled); err != nil || ctx.Err() != nil {
		return ErrWitness
	}
	return nil
}
