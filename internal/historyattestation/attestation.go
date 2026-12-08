// Package historyattestation authenticates scoped, fresh readback of durable
// history cursors. It does not establish independent local custody or activate
// a writer. The verifier, not the source, supplies all expected pins.
package historyattestation

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
)

const Protocol = "guarded-history-attestation/v1"
const Controller = "controller"
const Owner = "owner"

var ErrAttestation = errors.New("guarded history attestation unavailable or mismatched")

type Pins struct {
	Scope     [32]byte
	Lineage   [32]byte
	Challenge [32]byte
}

type Head struct {
	Generation uint64
	Digest     [32]byte
}

type Signed struct {
	Protocol   string   `json:"protocol"`
	Role       string   `json:"role"`
	Scope      [32]byte `json:"scope"`
	Lineage    [32]byte `json:"lineage"`
	Challenge  [32]byte `json:"challenge"`
	Generation uint64   `json:"generation"`
	Digest     [32]byte `json:"digest"`
	Signature  []byte   `json:"signature,omitempty"`
}

func (s Signed) payload() ([]byte, error) {
	if s.Protocol != Protocol || s.Role != Controller && s.Role != Owner || s.Generation == 0 {
		return nil, ErrAttestation
	}
	for _, pin := range [][32]byte{s.Scope, s.Lineage, s.Challenge, s.Digest} {
		if pin == ([32]byte{}) {
			return nil, ErrAttestation
		}
	}
	s.Signature = nil
	return json.Marshal(s)
}

// Sign authenticates one measured cursor with a role-specific, independently
// provisioned private key. It must not be exposed as a user-supplied signer API.
func Sign(role string, pins Pins, head Head, private ed25519.PrivateKey) (Signed, error) {
	s := Signed{Protocol: Protocol, Role: role, Scope: pins.Scope, Lineage: pins.Lineage,
		Challenge: pins.Challenge, Generation: head.Generation, Digest: head.Digest}
	raw, err := s.payload()
	if err != nil || len(private) != ed25519.PrivateKeySize {
		return Signed{}, ErrAttestation
	}
	s.Signature = ed25519.Sign(private, raw)
	return s, nil
}

// Verify requires an independently pinned role key and a fresh, one-use
// challenge controlled by the verifier. A fresh signature for an old head is
// possible after rollback; comparison with the independent witness is required.
func (s Signed) Verify(expectedRole string, pins Pins, key ed25519.PublicKey) (Head, error) {
	if s.Role != expectedRole || s.Scope != pins.Scope || s.Lineage != pins.Lineage ||
		s.Challenge != pins.Challenge || len(key) != ed25519.PublicKeySize || len(s.Signature) != ed25519.SignatureSize {
		return Head{}, ErrAttestation
	}
	raw, err := s.payload()
	if err != nil || !ed25519.Verify(key, raw, s.Signature) {
		return Head{}, ErrAttestation
	}
	return Head{Generation: s.Generation, Digest: s.Digest}, nil
}
