//go:build linux

// Package dirintake coordinates exact stock JIT runner intake closure and
// accepted-work settlement for guarded Incus dir scaling.
//
// Stock GitHub Actions REST APIs and stock GARM v0.2.2 do not provide an
// atomic runner-intake-closure and settled-work fence: a job-completed API
// response, a 204/404 runner removal response, or missing job events cannot
// prove that no additional job was dispatched or remains in flight. When no
// commissioned external intake-fence authority is attached, this package fails
// closed with ErrUpstreamIntakeContractMissing so destructive STOP/DELETE
// remain held.
package dirintake

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

const (
	DirIntakeFenceVersion = "garm-native-dir-intake-fence/v1"
	maxFenceLifetime      = 10 * time.Second
	maxFenceBodyBytes     = 8192
)

var (
	// ErrUpstreamIntakeContractMissing identifies the exact upstream gap when
	// operating against stock GitHub Actions and stock GARM v0.2.2 without a
	// separately commissioned intake-closure authority.
	ErrUpstreamIntakeContractMissing = errors.New("stock GitHub Actions REST API and stock GARM v0.2.2 do not provide an atomic runner-intake-closure and accepted-work settlement fence; keep destructive STOP/DELETE held")
	ErrIntakePending                 = errors.New("runner intake closure or accepted-work settlement pending; retain charge")
	ErrIntakeConflict                = errors.New("runner intake identity conflict or same-name replacement detected; retain charge")
	ErrIntakeAuthorityUnavailable    = errors.New("external runner intake authority unavailable; retain charge")
)

// DirIntakeFenceStatement is signed by an independently commissioned runner
// intake-closure authority over the exact original incarnation, numeric GitHub
// runner ID, authenticated job/run-attempt key, and optional local guest
// settlement digest.
type DirIntakeFenceStatement struct {
	Version               string          `json:"version"`
	OriginalSHA256        string          `json:"original_sha256"`
	AllocationSHA256      string          `json:"allocation_sha256"`
	RunnerID              int64           `json:"runner_id"`
	RunnerName            string          `json:"runner_name"`
	Job                   cihealth.JobKey `json:"job"`
	CompletedAt           time.Time       `json:"completed_at"`
	LocalSettlementSHA256 string          `json:"local_settlement_sha256,omitempty"`
	FenceID               string          `json:"fence_id"`
	ContinuityDigest      string          `json:"continuity_digest,omitempty"`
	Challenge             string          `json:"challenge"`
	ClosedAt              time.Time       `json:"closed_at"`
	ObservedAt            time.Time       `json:"observed_at"`
	ExpiresAt             time.Time       `json:"expires_at"`
}

type DirIntakeFenceEnvelope struct {
	Statement  DirIntakeFenceStatement `json:"statement"`
	Signature  string                  `json:"signature"`
	Continuity *ContinuityEvidence     `json:"continuity,omitempty"`
}

// VerifiedFence is the opaque verified output of VerifyDirIntakeFence.
type VerifiedFence struct {
	statement DirIntakeFenceStatement
	opening   *ContinuityEnvelope
}

func (f VerifiedFence) FenceID() string       { return f.statement.FenceID }
func (f VerifiedFence) ExpiresAt() time.Time  { return f.statement.ExpiresAt }
func (f VerifiedFence) ClosedAt() time.Time   { return f.statement.ClosedAt }
func (f VerifiedFence) ObservedAt() time.Time { return f.statement.ObservedAt }
func (f VerifiedFence) Statement() DirIntakeFenceStatement {
	return f.statement
}

func validHex32(s string) bool {
	if len(s) != 64 || s == strings.Repeat("0", 64) {
		return false
	}
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s
}

func randomChallenge() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", ErrIntakeAuthorityUnavailable
	}
	return hex.EncodeToString(raw[:]), nil
}

// DeterministicFenceID derives a stable 64-hex fence identifier bound to the
// exact original incarnation, numeric runner ID, job/attempt key, and
// authority-provided closed epoch token. Duplicate close/verify observations
// for the same original yield the identical fence ID.
func DeterministicFenceID(target admission.GuardedDirDrainTarget, authorityCloseEpoch string) (string, error) {
	if !validDrainTarget(target) || !validHex32(authorityCloseEpoch) {
		return "", ErrIntakeConflict
	}
	payload, err := json.Marshal([]any{
		target.Original.Digest(),
		target.Original.PreStart.Allocation.Digest(),
		target.RunnerID,
		target.Job,
		target.CompletedAt.UTC().Format(time.RFC3339Nano),
		authorityCloseEpoch,
	})
	if err != nil {
		return "", ErrIntakeConflict
	}
	sum := sha256.Sum256(append([]byte("garm-dir-intake-fence-id/v1\x00"), payload...))
	return hex.EncodeToString(sum[:]), nil
}

func validDrainTarget(target admission.GuardedDirDrainTarget) bool {
	return target.Original.Valid() && target.Original.PreStart.Allocation.Staged() &&
		target.RunnerID > 0 && target.Job.JobID > 0 && target.Job.Attempt.RunID > 0 &&
		target.Job.Attempt.Attempt > 0 && target.Job.Attempt.RepositoryID > 0 &&
		target.Job.Attempt.WorkflowID > 0 && target.Job.Attempt.Source != "" &&
		!target.CompletedAt.IsZero()
}

// SignDirIntakeFence signs a canonical DirIntakeFenceStatement with the
// commissioned intake authority's Ed25519 private key.
func SignDirIntakeFence(stmt DirIntakeFenceStatement, signer ed25519.PrivateKey) (DirIntakeFenceEnvelope, error) {
	if len(signer) != ed25519.PrivateKeySize || stmt.Version != DirIntakeFenceVersion {
		return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
	}
	raw, err := json.Marshal(stmt)
	if err != nil {
		return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
	}
	sig := ed25519.Sign(signer, append([]byte(DirIntakeFenceVersion+"\x00"), raw...))
	return DirIntakeFenceEnvelope{
		Statement: stmt,
		Signature: hex.EncodeToString(sig),
	}, nil
}

// VerifyDirIntakeFence validates canonical encoding, Ed25519 signature, exact
// original & numeric runner & job/attempt bindings, optional local settlement
// corroboration, fresh challenge, and bounded time validity.
func VerifyDirIntakeFence(raw []byte, pubKey ed25519.PublicKey, target admission.GuardedDirDrainTarget,
	wantLocalSettlementSHA, challenge string, now time.Time, pins ...ContinuityPin) (VerifiedFence, error) {
	if len(raw) == 0 || len(raw) > maxFenceBodyBytes || len(pubKey) != ed25519.PublicKeySize ||
		!validDrainTarget(target) || !validHex32(challenge) || now.IsZero() {
		return VerifiedFence{}, ErrIntakeConflict
	}
	if wantLocalSettlementSHA != "" && !validHex32(wantLocalSettlementSHA) {
		return VerifiedFence{}, ErrIntakeConflict
	}
	var env DirIntakeFenceEnvelope
	if json.Unmarshal(raw, &env) != nil {
		return VerifiedFence{}, ErrIntakeConflict
	}
	canonical, err := json.Marshal(env)
	if err != nil || !bytes.Equal(raw, canonical) {
		return VerifiedFence{}, ErrIntakeConflict
	}
	s := env.Statement
	if s.Version != DirIntakeFenceVersion ||
		s.OriginalSHA256 != target.Original.Digest() ||
		s.AllocationSHA256 != target.Original.PreStart.Allocation.Digest() ||
		s.RunnerID != target.RunnerID ||
		s.RunnerName != target.Original.PreStart.NativeName ||
		s.Job != target.Job ||
		!s.CompletedAt.Equal(target.CompletedAt) ||
		!validHex32(s.FenceID) ||
		s.Challenge != challenge {
		return VerifiedFence{}, ErrIntakeConflict
	}
	if wantLocalSettlementSHA != "" && s.LocalSettlementSHA256 != wantLocalSettlementSHA {
		return VerifiedFence{}, ErrIntakeConflict
	}
	if s.ClosedAt.IsZero() || s.ObservedAt.IsZero() || s.ExpiresAt.IsZero() ||
		s.ClosedAt.Before(s.CompletedAt) || s.ObservedAt.Before(s.ClosedAt) ||
		!s.ExpiresAt.After(s.ObservedAt) || s.ExpiresAt.Sub(s.ObservedAt) > maxFenceLifetime ||
		now.Before(s.ObservedAt) || !now.Before(s.ExpiresAt) {
		return VerifiedFence{}, ErrIntakePending
	}
	sig, err := hex.DecodeString(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != env.Signature {
		return VerifiedFence{}, ErrIntakeConflict
	}
	stmtRaw, err := json.Marshal(s)
	if err != nil {
		return VerifiedFence{}, ErrIntakeConflict
	}
	if !ed25519.Verify(pubKey, append([]byte(DirIntakeFenceVersion+"\x00"), stmtRaw...), sig) {
		return VerifiedFence{}, ErrIntakeConflict
	}
	if len(pins) > 1 || len(pins) == 0 && (s.ContinuityDigest != "" || env.Continuity != nil) {
		return VerifiedFence{}, ErrContinuityBroken
	}
	if len(pins) == 1 {
		pin := pins[0]
		binding := BindContinuity(target.Original.PreStart.Allocation, target.RunnerID, target.Original.PreStart.NativeName)
		digest, err := pin.verifySettled(env.Continuity, binding, s.ClosedAt)
		if err != nil || digest != s.ContinuityDigest || pin.PublicKeyHex == hex.EncodeToString(pubKey) {
			return VerifiedFence{}, ErrContinuityBroken
		}
	}
	fence := VerifiedFence{statement: s}
	if env.Continuity != nil {
		fence.opening = &env.Continuity.Opening
	}
	return fence, nil
}
