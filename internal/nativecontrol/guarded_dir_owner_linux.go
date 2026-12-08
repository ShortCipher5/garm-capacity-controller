//go:build linux

package nativecontrol

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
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
