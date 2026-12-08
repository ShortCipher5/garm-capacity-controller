package nativeidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

const DirHeadroomVersion = "garm-native-dir-headroom/v1"

type DirHeadroomStatement struct {
	Version          string    `json:"version"`
	StorageBackend   string    `json:"storage_backend"`
	AllocationSHA256 string    `json:"allocation_sha256"`
	BackingDirectory DirMount  `json:"backing_directory"`
	AvailableBytes   uint64    `json:"available_bytes"`
	Challenge        string    `json:"challenge"`
	ObservedAt       time.Time `json:"observed_at"`
	ExpiresAt        time.Time `json:"expires_at"`
}

type DirHeadroomEnvelope struct {
	Statement DirHeadroomStatement `json:"statement"`
	Signature string               `json:"signature"`
}

type DirHeadroomEvidence struct {
	statement DirHeadroomStatement
	signer    [ed25519.PublicKeySize]byte
}

// Current returns fresh available bytes from the exact outer ext4 mount. A
// confirmed zero is different from unavailable evidence. No release depends
// on changes in this measurement.
func (e DirHeadroomEvidence) Current(a DirAllocation, at time.Time) (available uint64, observed time.Time, ok bool) {
	s := e.statement
	if s.Version != DirHeadroomVersion || !a.Valid() || s.AllocationSHA256 != a.Digest() ||
		s.BackingDirectory != a.BackingDirectory || at.Before(s.ObservedAt) || !at.Before(s.ExpiresAt) {
		return 0, time.Time{}, false
	}
	return s.AvailableBytes, s.ObservedAt, true
}

func (e DirHeadroomEvidence) Digest() string {
	if e.statement.Version != DirHeadroomVersion {
		return ""
	}
	return dirCommitment(DirHeadroomVersion, e.statement)
}

func (e DirHeadroomEvidence) SameCustodyChallenge(l DirCustodyLease) bool {
	return e.statement.Version == DirHeadroomVersion && l.statement.Version == DirLeaseVersion &&
		e.signer == l.signer && e.statement.Challenge == l.statement.Challenge
}

func VerifyDirHeadroom(raw []byte, pinned ed25519.PublicKey, challenge string, now time.Time) (DirHeadroomEvidence, error) {
	var env DirHeadroomEnvelope
	if len(raw) == 0 || len(raw) > 4096 || !dirDigest(challenge) || now.IsZero() || json.Unmarshal(raw, &env) != nil {
		return DirHeadroomEvidence{}, ErrDirCustody
	}
	canonical, err := json.Marshal(env)
	s := env.Statement
	if err != nil || !bytes.Equal(raw, canonical) || s.Version != DirHeadroomVersion || s.StorageBackend != DirStorageBackend ||
		!dirDigest(s.AllocationSHA256) || !s.BackingDirectory.Valid() || s.BackingDirectory.DeviceMajor == 7 || s.Challenge != challenge ||
		s.ObservedAt.IsZero() || s.ObservedAt.Location() != time.UTC || s.ExpiresAt.Location() != time.UTC ||
		now.Before(s.ObservedAt) || !now.Before(s.ExpiresAt) || s.ExpiresAt.Sub(s.ObservedAt) > 10*time.Second ||
		!validDirSignature(DirHeadroomVersion+"\x00", env.Signature, s, pinned) {
		return DirHeadroomEvidence{}, ErrDirCustody
	}
	return DirHeadroomEvidence{statement: s, signer: [ed25519.PublicKeySize]byte(pinned)}, nil
}
