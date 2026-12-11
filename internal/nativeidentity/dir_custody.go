package nativeidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

const DirLeaseVersion = "garm-native-dir-storage-custody/v1"
const DirLeaseSignatureDomain = "garm-native-dir-storage-custody/v1\x00"

var ErrDirCustody = errors.New("dir storage custody unavailable; retain charge")

// DirLeaseStatement is signed by the independent allocation custodian after
// authenticating the exact live private filesystem and its exclusive fencing.
// The canonical writer and native owner cannot produce it themselves.
type DirLeaseStatement struct {
	Version          string    `json:"version"`
	StorageBackend   string    `json:"storage_backend"`
	AllocationSHA256 string    `json:"allocation_sha256"`
	PreStartSHA256   string    `json:"pre_start_sha256"`
	PolicyGeneration uint64    `json:"policy_generation,omitempty"`
	PolicySHA256     string    `json:"exclusion_policy_sha256,omitempty"`
	Challenge        string    `json:"challenge"`
	ObservedAt       time.Time `json:"observed_at"`
	ExpiresAt        time.Time `json:"expires_at"`
}

type DirLeaseEnvelope struct {
	Statement DirLeaseStatement `json:"statement"`
	Signature string            `json:"signature"`
}

type DirCustodyLease struct {
	statement DirLeaseStatement
	signer    [ed25519.PublicKeySize]byte
}

func (l DirCustodyLease) PermitsCreate(a DirAllocation, at time.Time) bool {
	return a.Valid() && l.fresh(at) && l.statement.PreStartSHA256 == "" && l.statement.AllocationSHA256 == a.Digest()
}

func (l DirCustodyLease) PermitsStart(original DirPreStart, at time.Time) bool {
	return original.Valid() && l.fresh(at) && l.statement.PreStartSHA256 == original.Digest() &&
		l.statement.AllocationSHA256 == original.Allocation.Digest()
}

func (l DirCustodyLease) fresh(at time.Time) bool {
	return l.statement.Version == DirLeaseVersion && !at.IsZero() && !at.Before(l.statement.ObservedAt) && at.Before(l.statement.ExpiresAt)
}

// VerifyDirCustodyLease checks the canonical challenge-bound statement against
// a protected independent public key. A CREATE lease cannot authorize START.
func VerifyDirCustodyLease(data []byte, key ed25519.PublicKey, challenge string, now time.Time) (DirCustodyLease, error) {
	if len(data) == 0 || len(data) > 4096 || len(key) != ed25519.PublicKeySize ||
		bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) || !dirDigest(challenge) || now.IsZero() {
		return DirCustodyLease{}, ErrDirCustody
	}
	var env DirLeaseEnvelope
	if json.Unmarshal(data, &env) != nil {
		return DirCustodyLease{}, ErrDirCustody
	}
	canonical, err := json.Marshal(env)
	s := env.Statement
	if err != nil || !bytes.Equal(canonical, data) || s.Version != DirLeaseVersion || s.StorageBackend != DirStorageBackend ||
		((s.PolicyGeneration != 0 || s.PolicySHA256 != "") && (s.PolicyGeneration == 0 || !dirDigest(s.PolicySHA256))) ||
		!dirDigest(s.AllocationSHA256) || (s.PreStartSHA256 != "" && !dirDigest(s.PreStartSHA256)) || s.Challenge != challenge ||
		s.ObservedAt.IsZero() || s.ObservedAt.Location() != time.UTC || s.ExpiresAt.Location() != time.UTC ||
		now.Before(s.ObservedAt) || !now.Before(s.ExpiresAt) || s.ExpiresAt.Sub(s.ObservedAt) > 30*time.Second {
		return DirCustodyLease{}, ErrDirCustody
	}
	if !validDirSignature(DirLeaseSignatureDomain, env.Signature, s, key) {
		return DirCustodyLease{}, ErrDirCustody
	}
	return DirCustodyLease{statement: s, signer: [ed25519.PublicKeySize]byte(key)}, nil
}

func validDirSignature(domain, encoded string, statement any, key ed25519.PublicKey) bool {
	if len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) || len(encoded) != ed25519.SignatureSize*2 {
		return false
	}
	signature, err := hex.DecodeString(encoded)
	payload, marshalErr := json.Marshal(statement)
	return err == nil && hex.EncodeToString(signature) == encoded && marshalErr == nil &&
		ed25519.Verify(key, append([]byte(domain), payload...), signature)
}

// SignedBy lets a writer check that verified evidence used its own enrollment
// pin, even when another in-process client performed the signature check.
func (l DirCustodyLease) SignedBy(key ed25519.PublicKey) bool {
	return l.statement.Version == DirLeaseVersion && len(key) == ed25519.PublicKeySize && bytes.Equal(l.signer[:], key)
}

func (l DirCustodyLease) MatchesChallenge(challenge string) bool {
	return dirDigest(challenge) && l.statement.Version == DirLeaseVersion && l.statement.Challenge == challenge
}

// AttestsExclusionPolicy verifies the independent custodian's signed enrollment
// after it checked the live exclusion enforcer and allocation under this lease.
func (l DirCustodyLease) AttestsExclusionPolicy(generation uint64, digest string) bool {
	return generation > 0 && dirDigest(digest) && l.statement.PolicyGeneration == generation && l.statement.PolicySHA256 == digest
}
