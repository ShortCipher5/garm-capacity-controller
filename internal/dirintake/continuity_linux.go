//go:build linux

package dirintake

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/ed25519key"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const (
	ContinuityProofVersion = "garm-dir-egress-continuity/v2"
	// The independent authority must own an exclusive fail-closed transport
	// boundary. This protocol does not implement or commission that boundary.
	ContinuityMechanism   = "exclusive-private-egress/v1"
	maxContinuityLifetime = 10 * time.Second
)

var ErrContinuityBroken = errors.New("independent continuous mediated egress enforcement unproven; retain charge")

// ContinuityPin is commissioned per allocation. The lease must never be
// reissued for another boundary or restarted after an unproven interval.
type ContinuityPin struct {
	PublicKeyHex      string `json:"public_key_hex"`
	LeaseID           string `json:"lease_id"`
	EnforcementSHA256 string `json:"enforcement_sha256"`
}

func (p ContinuityPin) publicKey() ed25519.PublicKey {
	if !validHex32(p.PublicKeyHex) {
		return nil
	}
	key, _ := hex.DecodeString(p.PublicKeyHex)
	if !ed25519key.ValidPublicKey(key) {
		return nil
	}
	return ed25519.PublicKey(key)
}

func (p ContinuityPin) Valid() bool {
	return p.publicKey() != nil && validHex32(p.LeaseID) && validHex32(p.EnforcementSHA256)
}

type ContinuityBinding struct {
	AllocationSHA256 string `json:"allocation_sha256"`
	RunnerID         int64  `json:"runner_id"`
	RunnerName       string `json:"runner_name"`
	OwnerIncarnation string `json:"owner_incarnation"`
	OwnerScopeSHA256 string `json:"owner_scope_sha256"`
	PolicyDigest     string `json:"policy_digest"`
	BootID           string `json:"boot_id"`
}

func BindContinuity(a nativeidentity.DirAllocation, runnerID int64, runnerName string) ContinuityBinding {
	return ContinuityBinding{
		AllocationSHA256: a.Digest(), RunnerID: runnerID, RunnerName: runnerName,
		OwnerIncarnation: a.OwnerIncarnation, OwnerScopeSHA256: a.OwnerScopeSHA256,
		PolicyDigest: a.PolicyDigest, BootID: a.BootID,
	}
}

func (b ContinuityBinding) valid() bool {
	return validHex32(b.AllocationSHA256) && b.RunnerID > 0 && b.RunnerName != "" && len(b.RunnerName) <= 128 &&
		validHex32(b.OwnerIncarnation) && validHex32(b.OwnerScopeSHA256) && validHex32(b.PolicyDigest) && b.BootID != ""
}

// ContinuityRequest reads an existing lease. It confers no authority to
// create, resume, sign caller-supplied facts, or alter the network.
type ContinuityRequest struct {
	Binding           ContinuityBinding `json:"binding"`
	LeaseID           string            `json:"lease_id"`
	EnforcementSHA256 string            `json:"enforcement_sha256"`
	Challenge         string            `json:"challenge"`
	MustCoverThrough  time.Time         `json:"must_cover_through"`
}

func (r ContinuityRequest) valid() bool {
	return r.Binding.valid() && validHex32(r.LeaseID) && validHex32(r.EnforcementSHA256) && validHex32(r.Challenge)
}

type ContinuityStatement struct {
	Version           string            `json:"version"`
	Mechanism         string            `json:"mechanism"`
	Request           ContinuityRequest `json:"request"`
	StartedAt         time.Time         `json:"started_at"`
	ContinuousThrough time.Time         `json:"continuous_through"`
	ObservedAt        time.Time         `json:"observed_at"`
	ExpiresAt         time.Time         `json:"expires_at"`
}

type ContinuityEnvelope struct {
	Statement    ContinuityStatement `json:"statement"`
	SignatureHex string              `json:"signature_hex"`
}

type ContinuityEvidence struct {
	Opening ContinuityEnvelope `json:"opening"`
	Closing ContinuityEnvelope `json:"closing"`
}

func canonicalContinuityBytes(stmt ContinuityStatement) ([]byte, error) {
	raw, err := json.Marshal(stmt)
	return append([]byte("garm-dir-egress-continuity-sign/v2\x00"), raw...), err
}

func (p ContinuityPin) verify(env ContinuityEnvelope, req ContinuityRequest, now time.Time) error {
	s := env.Statement
	if !p.Valid() || !req.valid() || !now.Before(s.ExpiresAt) || now.Before(s.ObservedAt) ||
		s.Version != ContinuityProofVersion || s.Mechanism != ContinuityMechanism ||
		s.Request != req || req.LeaseID != p.LeaseID || req.EnforcementSHA256 != p.EnforcementSHA256 ||
		s.StartedAt.IsZero() || s.ContinuousThrough.Before(s.StartedAt) ||
		s.ObservedAt.Before(s.ContinuousThrough) ||
		s.ObservedAt.Sub(s.ContinuousThrough) > maxContinuityLifetime ||
		s.ContinuousThrough.Before(req.MustCoverThrough) ||
		!s.ExpiresAt.After(s.ObservedAt) || s.ExpiresAt.Sub(s.ObservedAt) > maxContinuityLifetime {
		return ErrContinuityBroken
	}
	sig, err := hex.DecodeString(env.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != env.SignatureHex {
		return ErrContinuityBroken
	}
	msg, err := canonicalContinuityBytes(s)
	if err != nil || !ed25519.Verify(p.publicKey(), msg, sig) {
		return ErrContinuityBroken
	}
	return nil
}

// VerifyOpening verifies a retained opening reply as it was signed, and
// checks that it predates the durable broker commission.
func (p ContinuityPin) VerifyOpening(env *ContinuityEnvelope, binding ContinuityBinding, commissionedAt time.Time) error {
	if env == nil {
		return ErrContinuityBroken
	}
	s := env.Statement
	if s.Request.Binding != binding || !s.Request.MustCoverThrough.IsZero() || !commissionedAt.Before(s.ExpiresAt) {
		return ErrContinuityBroken
	}
	return p.verify(*env, s.Request, commissionedAt)
}

func (p ContinuityPin) verifySettled(e *ContinuityEvidence, binding ContinuityBinding, closedAt time.Time) (string, error) {
	if e == nil {
		return "", ErrContinuityBroken
	}
	open, close := e.Opening.Statement, e.Closing.Statement
	if open.Request.Binding != binding || close.Request.Binding != binding ||
		!open.Request.MustCoverThrough.IsZero() || !close.Request.MustCoverThrough.Equal(closedAt) ||
		open.Request.Challenge == close.Request.Challenge ||
		!open.ObservedAt.Before(closedAt) || !open.StartedAt.Equal(close.StartedAt) ||
		p.verify(e.Opening, open.Request, open.ObservedAt) != nil ||
		p.verify(e.Closing, close.Request, close.ObservedAt) != nil {
		return "", ErrContinuityBroken
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return "", ErrContinuityBroken
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

type ContinuityProvider func(context.Context, ContinuityRequest) (ContinuityEnvelope, error)

func (p ContinuityPin) read(ctx context.Context, read ContinuityProvider, binding ContinuityBinding, through time.Time) (ContinuityEnvelope, error) {
	if ctx == nil || ctx.Err() != nil || read == nil || !binding.valid() || !p.Valid() {
		return ContinuityEnvelope{}, ErrContinuityBroken
	}
	challenge, err := randomChallenge()
	if err != nil {
		return ContinuityEnvelope{}, err
	}
	req := ContinuityRequest{
		Binding: binding, LeaseID: p.LeaseID, EnforcementSHA256: p.EnforcementSHA256,
		Challenge: challenge, MustCoverThrough: through.UTC(),
	}
	env, err := read(ctx, req)
	if err != nil || ctx.Err() != nil || p.verify(env, req, time.Now().UTC()) != nil {
		return ContinuityEnvelope{}, ErrContinuityBroken
	}
	return env, nil
}
