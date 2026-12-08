package nativeidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

const DirWriteVersion = "garm-native-dir-owner-write/v1"
const DirWriteSignatureDomain = "garm-native-dir-owner-write/v1\x00"

// DirWriteStatement is the canonical writer's one-phase authorization. For
// STOP and DELETE the terminal job/intake fence must already be durable. For
// DELETE the owner must also have proved termination of the original PID
// namespace before the writer issues the claim.
type DirWriteStatement struct {
	Version        string    `json:"version"`
	StorageBackend string    `json:"storage_backend"`
	Phase          string    `json:"phase"`
	OriginalSHA256 string    `json:"original_sha256"`
	ClaimSHA256    string    `json:"claim_sha256"`
	DispatchSHA256 string    `json:"dispatch_sha256"`
	HeadroomSHA256 string    `json:"headroom_sha256"`
	JobFenceSHA256 string    `json:"job_fence_sha256"`
	NamespaceExit  string    `json:"namespace_exit_sha256"`
	Challenge      string    `json:"challenge"`
	ObservedAt     time.Time `json:"observed_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

type DirWriteEnvelope struct {
	Statement DirWriteStatement `json:"statement"`
	Signature string            `json:"signature"`
}

type DirWriteAuthorization struct {
	statement DirWriteStatement
	signer    [ed25519.PublicKeySize]byte
}

func (a DirWriteAuthorization) Permits(phase, original, claim, dispatch, headroom, jobFence, namespaceExit string, at time.Time) bool {
	s := a.statement
	return s.Version == DirWriteVersion && s.Phase == phase && s.OriginalSHA256 == original &&
		s.ClaimSHA256 == claim && s.DispatchSHA256 == dispatch && s.HeadroomSHA256 == headroom && s.JobFenceSHA256 == jobFence &&
		s.NamespaceExit == namespaceExit && !at.Before(s.ObservedAt) && at.Before(s.ExpiresAt)
}

func (a DirWriteAuthorization) IndependentOf(lease DirCustodyLease) bool {
	return a.statement.Version == DirWriteVersion && lease.statement.Version == DirLeaseVersion && a.signer != lease.signer
}

// DispatchDeadline supplies the earliest expiry after the owner has validated
// the exact current phase authorization and its required storage evidence.
func (a DirWriteAuthorization) DispatchDeadline(lease DirCustodyLease, headroom DirHeadroomEvidence) time.Time {
	deadline := a.statement.ExpiresAt
	if (a.statement.Phase == "create" || a.statement.Phase == "bootstrap" || a.statement.Phase == "start") && lease.statement.ExpiresAt.Before(deadline) {
		deadline = lease.statement.ExpiresAt
	}
	if a.statement.Phase == "create" && headroom.statement.ExpiresAt.Before(deadline) {
		deadline = headroom.statement.ExpiresAt
	}
	return deadline
}

func VerifyDirWriteAuthorization(raw []byte, pinned ed25519.PublicKey, challenge string, now time.Time) (DirWriteAuthorization, error) {
	var env DirWriteEnvelope
	if len(raw) == 0 || len(raw) > 4096 || !dirDigest(challenge) || now.IsZero() || json.Unmarshal(raw, &env) != nil {
		return DirWriteAuthorization{}, ErrDirCustody
	}
	canonical, err := json.Marshal(env)
	s := env.Statement
	if err != nil || !bytes.Equal(raw, canonical) || s.Version != DirWriteVersion || s.StorageBackend != DirStorageBackend ||
		!dirDigest(s.OriginalSHA256) || !dirDigest(s.ClaimSHA256) || !dirDigest(s.DispatchSHA256) || s.Challenge != challenge ||
		s.ObservedAt.IsZero() || s.ObservedAt.Location() != time.UTC || s.ExpiresAt.Location() != time.UTC ||
		now.Before(s.ObservedAt) || !now.Before(s.ExpiresAt) || s.ExpiresAt.Sub(s.ObservedAt) > 30*time.Second {
		return DirWriteAuthorization{}, ErrDirCustody
	}
	switch s.Phase {
	case "create":
		if !dirDigest(s.HeadroomSHA256) || s.JobFenceSHA256 != "" || s.NamespaceExit != "" {
			return DirWriteAuthorization{}, ErrDirCustody
		}
	case "bootstrap", "start":
		if s.HeadroomSHA256 != "" || s.JobFenceSHA256 != "" || s.NamespaceExit != "" {
			return DirWriteAuthorization{}, ErrDirCustody
		}
	case "stop":
		if s.HeadroomSHA256 != "" || !dirDigest(s.JobFenceSHA256) || s.NamespaceExit != "" {
			return DirWriteAuthorization{}, ErrDirCustody
		}
	case "delete":
		if s.HeadroomSHA256 != "" || !dirDigest(s.JobFenceSHA256) || !dirDigest(s.NamespaceExit) {
			return DirWriteAuthorization{}, ErrDirCustody
		}
	default:
		return DirWriteAuthorization{}, ErrDirCustody
	}
	if !validDirSignature(DirWriteSignatureDomain, env.Signature, s, pinned) {
		return DirWriteAuthorization{}, ErrDirCustody
	}
	return DirWriteAuthorization{statement: s, signer: [ed25519.PublicKeySize]byte(pinned)}, nil
}

// DirBootstrapDispatch binds the fixed file batch to the exact stopped
// original and the original canonical bootstrap bytes.
func DirBootstrapDispatch(pre DirPreStart, payloadSHA string) string {
	if !pre.Valid() || !pre.Allocation.Staged() || !dirDigest(payloadSHA) {
		return ""
	}
	return dirCommitment("garm-native-dir-bootstrap-dispatch/v1", [2]string{pre.Digest(), payloadSHA})
}

func DirBootstrapClaim(pre DirPreStart, dispatch string) string {
	if !pre.Valid() || !pre.Allocation.Staged() || !dirDigest(dispatch) {
		return ""
	}
	return Fingerprint([]byte("dir-bootstrap-phase/v1\x00" + pre.ParentClaim + "\x00" + dispatch))
}

func DirStartClaim(pre DirPreStart, bootstrapReceiptSHA, dispatch string) string {
	if !pre.Valid() || !pre.Allocation.Staged() || !dirDigest(bootstrapReceiptSHA) || !dirDigest(dispatch) {
		return ""
	}
	return Fingerprint([]byte("dir-start-phase/v1\x00" + pre.Digest() + "\x00" + bootstrapReceiptSHA + "\x00" + dispatch))
}

// DirNamespaceExitCommitment identifies which original STOP the native
// owner's retained kernel proof must establish. It is a locator, not proof.
func DirNamespaceExitCommitment(original DirIncarnation, stopOperation string) string {
	if !original.Valid() || !dirUUID(stopOperation) {
		return ""
	}
	return dirCommitment("garm-native-dir-namespace-exit/v1", [2]string{original.Digest(), stopOperation})
}
