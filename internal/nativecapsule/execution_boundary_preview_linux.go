//go:build linux

package nativecapsule

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
)

// verifyExecutionBoundaryPreview is only called by the opted-in preview. It composes
// existing readbacks for an isolated capsule without changing nativeapi's
// execution gate, adding a route, or minting owner or job authority.
func (r *Running) verifyExecutionBoundaryPreview(ctx context.Context, enrolledEgress nativeegress.Birth, expectedPlan string) error {
	if ctx == nil || ctx.Err() != nil || r == nil || r.staged == nil ||
		r.staged.peer == nil || r.staged.partition == nil || r.staged.provisioningBirth.state == nil || !hash(expectedPlan) ||
		r.clientClaimed == nil || !r.clientClaimed.Load() || r.budgets == nil ||
		!hash(r.nativeSHA) || !hash(r.LauncherSHA256()) ||
		!previewBoundaryIdentityMatches(r.BirthID(), r.staged.peer.BirthID(), r.Storage(), r.network.Record(), enrolledEgress.Record()) ||
		r.EgressDigest() != enrolledEgress.Policy().Digest() || !r.staged.peer.Executable(r.nativeSHA) {
		return ErrCapsule
	}
	// CheckScope alone intentionally permits pre-seal provisioning. Require
	// the original committed provisioning and the held sealed budget.
	r.budgets.mu.Lock()
	sealed := r.budgets.attempted && r.budgets.sealed != nil
	r.budgets.mu.Unlock()
	if !sealed {
		return ErrCapsule
	}
	return runExecutionBoundaryPreviewChecks(ctx,
		r.CheckScope,
		func(ctx context.Context) error {
			if r.staged.provisioningBirth.verifyCommitted(ctx, expectedPlan) != nil {
				return ErrCapsule
			}
			_, err := r.StorageBudgets(ctx)
			return err
		},
		enrolledEgress.Recheck,
		func(ctx context.Context) error {
			if r.CheckScope(ctx) != nil || r.staged.provisioningBirth.verifyCommitted(ctx, expectedPlan) != nil || !r.staged.peer.Executable(r.nativeSHA) {
				return ErrCapsule
			}
			return nil
		},
	)
}

func previewBoundaryIdentityMatches(birthID, peerBirthID string, storage nativezfs.Record, held, enrolled nativeegress.Record) bool {
	// Only a pure prefilter. No record alone grants a successful readback.
	return hash(birthID) && peerBirthID == birthID && storage.CapsuleID == birthID && storage.UserNamespace != 0 &&
		storage.Dataset != "" && storage.RootGUID != "" && storage.GUID != "" &&
		storage.RuntimeGUID != "" && storage.PoolGUID != "" && storage.QuotaBytes > 0 &&
		held == enrolled && held.BirthID == birthID && held.Namespace != 0 && hash(held.PolicyDigest)
}

func runExecutionBoundaryPreviewChecks(ctx context.Context, scope, seal, egress, finalScope func(context.Context) error) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrCapsule
	}
	for _, check := range []func(context.Context) error{scope, seal, egress, finalScope} {
		if ctx.Err() != nil || check == nil || check(ctx) != nil || ctx.Err() != nil {
			return ErrCapsule
		}
	}
	return nil
}
