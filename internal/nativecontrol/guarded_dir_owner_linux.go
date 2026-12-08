//go:build linux

package nativecontrol

import (
	"context"
	"crypto/ed25519"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

// SubmitGuardedDirOwnerPhase is the closed Incus 7.0.2 write path. It derives
// the request hash from the actual compiled dispatch, then spends the durable
// original phase through the independent owner-write custodian. In particular
// it cannot issue a second native request to resolve a missing outcome.
func SubmitGuardedDirOwnerPhase(ctx context.Context, client *nativeapi.GuardedDirClient, keeper *writeranchor.RetirementClient,
	head writeranchor.Head, attempt DirWriteAttempt, prepared nativeapi.Prepared, guest nativeapi.GuardedDirGuest, stop nativeapi.DirNativeResult,
	preflight DirWritePreflight) (writeranchor.Head, nativeapi.DirNativeResult, error) {
	var result nativeapi.DirNativeResult
	action, err := nativeapi.GuardedDirAction(prepared, attempt.Phase)
	if !client.MatchesAllocation(attempt.Allocation) || err != nil || action.Digest() != attempt.DispatchHash {
		return writeranchor.Head{}, result, ErrControl
	}
	next, err := DispatchGuardedDirWrite(ctx, keeper, head, attempt, preflight, func(ctx context.Context) error {
		if attempt.Phase == "stop" || attempt.Phase == "delete" {
			if err := client.CheckGuardedDirRetirement(ctx, prepared, attempt.Incarnation, guest, attempt.Phase); err != nil {
				return err
			}
		}
		result, err = client.SubmitGuardedDir(ctx, prepared, action, attempt.PreStart, attempt.Incarnation, stop)
		return err
	})
	return next, result, err
}

func SubmitGuardedDirOwnerStart(ctx context.Context, client *nativeapi.GuardedDirClient, keeper *writeranchor.RetirementClient,
	head writeranchor.Head, attempt DirWriteAttempt, prepared nativeapi.Prepared, bootstrap []byte, owner ed25519.PublicKey,
	preflight DirWritePreflight) (writeranchor.Head, nativeapi.DirNativeResult, error) {
	var result nativeapi.DirNativeResult
	action, err := nativeapi.GuardedDirAction(prepared, "start")
	if err != nil || attempt.Phase != "start" || !attempt.Allocation.Staged() || !client.MatchesAllocation(attempt.Allocation) ||
		action.Digest() != attempt.DispatchHash || attempt.Claim == "" ||
		attempt.Claim != nativeidentity.DirStartClaim(attempt.PreStart, nativeidentity.Fingerprint(bootstrap), action.Digest()) {
		return writeranchor.Head{}, result, ErrControl
	}
	next, err := DispatchGuardedDirWrite(ctx, keeper, head, attempt, preflight, func(ctx context.Context) error {
		var err error
		result, err = client.SubmitGuardedDirStart(ctx, prepared, attempt.PreStart, bootstrap, owner)
		return err
	})
	return next, result, err
}

// SubmitGuardedDirOwnerBootstrap is the separately spent root-only file
// batch. A partial or uncertain write leaves the original in the stopped phase.
func SubmitGuardedDirOwnerBootstrap(ctx context.Context, client *nativeapi.GuardedDirClient, keeper *writeranchor.RetirementClient,
	head writeranchor.Head, attempt DirWriteAttempt, prepared nativeapi.Prepared, preflight DirWritePreflight) (writeranchor.Head, nativeapi.GuardedDirBootstrapFiles, error) {
	var files nativeapi.GuardedDirBootstrapFiles
	if attempt.Phase != "bootstrap" || !client.MatchesAllocation(attempt.Allocation) ||
		client.GuardedDirBootstrapDigest(prepared, attempt.PreStart) != attempt.DispatchHash {
		return writeranchor.Head{}, files, ErrControl
	}
	next, err := DispatchGuardedDirWrite(ctx, keeper, head, attempt, preflight, func(ctx context.Context) error {
		var err error
		files, err = client.DeliverGuardedDirBootstrap(ctx, prepared, attempt.PreStart, attempt.DispatchHash)
		return err
	})
	return next, files, err
}

func SubmitGuardedDirOwnerRetirement(ctx context.Context, client *nativeapi.GuardedDirClient, keeper *writeranchor.RetirementClient,
	head writeranchor.Head, attempt DirWriteAttempt, prepared nativeapi.Prepared, guest nativeapi.GuardedDirGuest,
	stop nativeapi.DirNativeResult, preflight DirWritePreflight,
	withIntakeFence func(context.Context, func(context.Context) error) error) (writeranchor.Head, nativeapi.DirNativeResult, error) {
	var result nativeapi.DirNativeResult
	action, err := nativeapi.GuardedDirAction(prepared, attempt.Phase)
	if !attempt.Allocation.Staged() || !client.MatchesAllocation(attempt.Allocation) ||
		err != nil || action.Digest() != attempt.DispatchHash || guest.Original() != attempt.Incarnation ||
		withIntakeFence == nil || attempt.Phase != "stop" && attempt.Phase != "delete" {
		return writeranchor.Head{}, result, ErrControl
	}
	next, err := DispatchGuardedDirWrite(ctx, keeper, head, attempt, preflight, func(ctx context.Context) error {
		var err error
		result, err = client.SubmitGuardedDirStagedRetirement(ctx, prepared, attempt.Phase, guest, stop, attempt.NamespaceExit, withIntakeFence)
		return err
	})
	return next, result, err
}
