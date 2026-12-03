package incussetup

import (
	"context"
	"crypto/hmac"
	"errors"
	"time"
)

// ErrBridgeDependencyGate marks a refused or blocked dry-run gate. A refusal
// happens before any executor call; a blocked outcome follows a lost or
// ambiguous execution and requires readback, never a blind retry.
var ErrBridgeDependencyGate = errors.New("Incus bridge dependency gate refused or blocked")

// BridgeDependencyTransaction is the exact reviewed change a gate may run:
// the single absent-to-install root row with its authenticated payload and
// suite pins. The frozen plan admits no upgrade, removal or extra package, so
// none can appear here.
type BridgeDependencyTransaction struct {
	TargetID string
	Package  VerifiedBridgePackage
}

// BridgeDependencyRecheck re-observes the exact host and package state bound
// by the frozen plan and returns nil only on an exact match. It runs after
// the approval and window checks but before any executor side effect.
type BridgeDependencyRecheck func(ctx context.Context, plan BridgeDependencyPlan) error

// BridgeDependencyExecutor performs the exact transaction once. Only fakes
// exist in this pass; no live apt, SSH or service path is wired to it.
type BridgeDependencyExecutor func(ctx context.Context, tx BridgeDependencyTransaction) error

// BridgeDependencyGate is a one-shot, dry-run apply gate for one frozen
// verified bridge plan. Opening it re-derives the plan from the verified
// input and exact host binding and requires the approved digest, so the
// transaction can never drift from what was reviewed.
type BridgeDependencyGate struct {
	plan      BridgeDependencyPlan
	tx        BridgeDependencyTransaction
	attempted bool
}

// OpenBridgeDependencyGate re-freezes the verified input against the exact
// inspected host and requires the presented approval to name that exact
// review, inside its window. Any drift refuses before an executor exists.
func OpenBridgeDependencyGate(in VerifiedBridgeDependencyInput, b VerifiedBridgeBinding, approvedDigest string, now time.Time) (BridgeDependencyGate, error) {
	var gate BridgeDependencyGate
	if !bridgeCanonicalSHA256(approvedDigest) {
		return gate, ErrBridgeDependencyGate
	}
	plan, err := FreezeVerifiedBridgeDependencyPlan(in, b, now)
	if err != nil || !hmac.Equal([]byte(plan.ReviewDigest()), []byte(approvedDigest)) {
		return BridgeDependencyGate{}, ErrBridgeDependencyGate
	}
	return BridgeDependencyGate{
		plan: plan,
		tx:   BridgeDependencyTransaction{TargetID: b.TargetID, Package: in.Package},
	}, nil
}

// Transaction exposes the exact reviewed change for display before any run.
func (g BridgeDependencyGate) Transaction() BridgeDependencyTransaction { return g.tx }

// Run rechecks the approval window and the current host/package state, then
// hands the exact transaction to the executor once. A lost or ambiguous
// executor result blocks the gate pending readback; the gate never retries.
func (g *BridgeDependencyGate) Run(ctx context.Context, recheck BridgeDependencyRecheck, exec BridgeDependencyExecutor, now time.Time) error {
	if g.attempted || !g.plan.Current(now) || recheck == nil || exec == nil {
		return ErrBridgeDependencyGate
	}
	if err := recheck(ctx, g.plan); err != nil {
		return ErrBridgeDependencyGate
	}
	g.attempted = true
	if err := exec(ctx, g.tx); err != nil {
		return ErrBridgeDependencyGate
	}
	return nil
}
