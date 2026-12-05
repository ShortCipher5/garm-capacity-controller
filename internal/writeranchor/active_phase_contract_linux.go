//go:build linux

package writeranchor

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"

	"github.com/ShortCipher5/garm-capacity-controller/internal/ed25519key"
)

const ActivePhaseProtocol = "garm-independent-active-writer-phase/v1"

// ActivePhaseBinding is enrolled outside the writer's restore domain. The
// advancing public key is a distinct operation-signing role, not a caller
// fingerprint or an inferred identity from the active ledger. V1 binds one
// writer generation and one externally pinned genesis and cannot hand over
// or rotate this role. A database cannot supply its own genesis pin.
type ActivePhaseBinding struct {
	Custodian        Binding
	WriterPublicKey  [ed25519.PublicKeySize]byte
	WriterGeneration uint64
	GenesisSHA256    string
}

func (b ActivePhaseBinding) valid() bool {
	key := b.WriterPublicKey
	pin := sha256.Sum256(key[:])
	keyID := hex.EncodeToString(pin[:])
	return b.Custodian.valid() && digest(b.GenesisSHA256) && ed25519key.ValidPublicKey(key[:]) &&
		b.WriterGeneration > 0 && b.WriterGeneration <= maxEpoch &&
		keyID != b.Custodian.Authority && keyID != b.Custodian.Scope && keyID != b.Custodian.Lineage
}

type ActivePhaseKind string

const (
	PhaseLedgerTransition ActivePhaseKind = "ledger-transition"
	PhaseOwnerClaim       ActivePhaseKind = "owner-claim"
	PhaseOwnerOutcome     ActivePhaseKind = "owner-outcome"
	PhaseExactRelease     ActivePhaseKind = "exact-release"
)

// ActivePhaseIntent names one exact canonical phase (not the parent RPC ID
// for a multi-phase lifecycle). CommandSHA256 must bind the canonical planned
// action/evidence in the caller's separate qualified mutation protocol. This
// package does not invent those bytes or treat a valid signature as physical proof.
type ActivePhaseIntent struct {
	OperationID   string
	Kind          ActivePhaseKind
	CommandSHA256 string
	Previous      Head
}

func (p ActivePhaseIntent) valid() bool {
	if !digest(p.OperationID) || !digest(p.CommandSHA256) || !p.Previous.valid() || p.Previous.Epoch >= maxEpoch {
		return false
	}
	switch p.Kind {
	case PhaseLedgerTransition, PhaseOwnerClaim, PhaseOwnerOutcome, PhaseExactRelease:
		return true
	}
	return false
}

type ActivePhaseCompletion struct {
	Intent ActivePhaseIntent
	Next   Head
}

func (c ActivePhaseCompletion) valid() bool {
	return c.Intent.valid() && c.Next.valid() && c.Next.Epoch == c.Intent.Previous.Epoch+1 &&
		c.Next.CheckpointSHA256 != c.Intent.Previous.CheckpointSHA256
}

// ActivePhaseReceipt is evidence of a custodian storage result only. An exact
// replay of a completed phase returns the original Next; it grants no ability
// to repeat a mutation. A hold has no Next and grants no dispatch capability.
// Repeating Reserve against a held row returns ErrHeld, not another success.
type ActivePhaseReceipt struct {
	Intent ActivePhaseIntent
	Held   bool
	Next   Head
}

type ActivePhaseStatus struct {
	Head    Head
	Pending *ActivePhaseIntent
}

// ActivePhaseReservationMessage returns a domain-separated digest to sign
// with the separately enrolled writer operation key. Reservation and
// completion signatures cannot be substituted for each other or another scope.
func ActivePhaseReservationMessage(b ActivePhaseBinding, p ActivePhaseIntent) ([sha256.Size]byte, error) {
	if !b.valid() || !p.valid() {
		return [sha256.Size]byte{}, ErrUnavailable
	}
	return activePhaseMessage(b, p, "reserve", nil), nil
}

// ActivePhaseCompletionMessage binds the terminal checkpoint to the exact
// original intent. The caller must independently attest the terminal state;
// the custodian checks signature, exact lineage and phase identity, not truth.
func ActivePhaseCompletionMessage(b ActivePhaseBinding, c ActivePhaseCompletion) ([sha256.Size]byte, error) {
	if !b.valid() || !c.valid() {
		return [sha256.Size]byte{}, ErrUnavailable
	}
	return activePhaseMessage(b, c.Intent, "complete", &c.Next), nil
}

func activePhaseMessage(b ActivePhaseBinding, p ActivePhaseIntent, verb string, next *Head) [sha256.Size]byte {
	h := sha256.New()
	for _, field := range []string{ActivePhaseProtocol, verb, b.Custodian.Authority, b.Custodian.Scope, b.Custodian.Lineage, b.GenesisSHA256} {
		activePhaseFrame(h, []byte(field))
	}
	activePhaseFrame(h, b.WriterPublicKey[:])
	activePhaseNumber(h, b.WriterGeneration)
	for _, field := range []string{p.OperationID, string(p.Kind), p.CommandSHA256, p.Previous.CheckpointSHA256} {
		activePhaseFrame(h, []byte(field))
	}
	activePhaseNumber(h, p.Previous.Epoch)
	if next != nil {
		activePhaseNumber(h, next.Epoch)
		activePhaseFrame(h, []byte(next.CheckpointSHA256))
	}
	return [sha256.Size]byte(h.Sum(nil))
}

func activePhaseFrame(h hash.Hash, value []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(value)))
	_, _ = h.Write(n[:])
	_, _ = h.Write(value)
}

func activePhaseNumber(h hash.Hash, value uint64) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], value)
	activePhaseFrame(h, n[:])
}

func activePhaseAuthorized(b ActivePhaseBinding, message [sha256.Size]byte, sig []byte) bool {
	return len(sig) == ed25519.SignatureSize && ed25519.Verify(ed25519.PublicKey(b.WriterPublicKey[:]), message[:], sig)
}
