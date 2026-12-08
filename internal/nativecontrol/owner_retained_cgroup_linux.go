//go:build linux

package nativecontrol

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// retainedCgroupOriginal is local-only diagnostic evidence. Neither a
// controller-only restart nor an old descriptor can recreate a lost owner.
type retainedCgroupOriginal struct {
	original nativeidentity.IdentityRecord
	proof    nativeapi.CgroupBoundRetirementEvidence
}

// observeRetainedCgroupOriginal is an opt-in in-process read, not an HTTP
// entry point. The expected owner scope and incarnation must be pinned
// independently by a future caller. Matching them is not an external write
// fence or a grant, and this evidence cannot release a charge.
func (o *executionOwner) observeRetainedCgroupOriginal(parent context.Context, scope ownerEpochScope, incarnation string, challenge [32]byte, deleteClaimID string) (retainedCgroupOriginal, error) {
	zero := retainedCgroupOriginal{}
	if o == nil || parent == nil || parent.Err() != nil || !hash(deleteClaimID) ||
		!o.epoch.matches(scope, incarnation, challenge) || !o.holdsOwnerEpochScope(scope) {
		return zero, ErrControl
	}
	began := time.Now()
	window := 5 * time.Second
	if deadline, ok := parent.Deadline(); ok && deadline.Sub(began) < window {
		window = deadline.Sub(began)
	}
	cutoff := began.Add(window)
	ctx, cancel := context.WithDeadline(parent, cutoff)
	defer cancel()
	deadline, _ := ctx.Deadline()
	alive := func() bool {
		now := time.Now()
		return ctx.Err() == nil && now.Before(cutoff) && now.Before(deadline)
	}
	if !alive() || !o.mu.TryLock() {
		return zero, ErrControl
	}
	x := o.retirementSteps[deleteClaimID]
	o.mu.Unlock()
	if x == nil || !alive() || !x.mu.TryLock() {
		return zero, ErrControl
	}
	defer x.mu.Unlock()
	if !alive() || x.retirement == nil || !x.reclamationCaptured ||
		!retirementMatches(x, x.retirement.intent) || x.retirement.stop == nil ||
		x.retirement.stop.current.Outcome != "succeeded" {
		return zero, ErrControl
	}
	step := x.retirement.deleted
	if step == nil || step.claim.ID != deleteClaimID ||
		!originalMatchesRetiredDelete(x.originalIdentity, x.guest.Generation(), step.current) {
		return zero, ErrControl
	}
	if _, err := o.snapshotOwnerEpoch(ctx, scope, incarnation, challenge); err != nil || !alive() {
		return zero, ErrControl
	}
	proof, err := o.api.ObserveCgroupBoundRetirementEvidence(ctx, x.prepared, step.operation, x.guest, x.reclamation)
	if err != nil || !proof.Fresh() || !alive() {
		return zero, ErrControl
	}
	original, ok := x.retainedOriginalForDelete(step, proof.Retirement())
	if !ok {
		return zero, ErrControl
	}
	if _, err := o.snapshotOwnerEpoch(ctx, scope, incarnation, challenge); err != nil || !proof.Fresh() || !alive() {
		return zero, ErrControl
	}
	return retainedCgroupOriginal{original: original, proof: proof}, nil
}
