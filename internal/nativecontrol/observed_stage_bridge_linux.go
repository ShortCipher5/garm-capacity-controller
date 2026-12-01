//go:build linux

package nativecontrol

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// stagedObservedPreviewSink sends the original private one-use seal to the
// authenticated transactional writer in-process. No bytes leave this process.
func stagedObservedPreviewSink(store *admission.SQLiteStore, ownerTLS *tls.ConnectionState, permit string) func(context.Context, neutralSealedMeasurement) error {
	return func(ctx context.Context, sealed neutralSealedMeasurement) error {
		return store.StageNeutralCapturePreview(ctx, ownerTLS, permit, admission.NeutralCapturePreviewSeal{
			Launch: sealed.initial, StartedAt: sealed.captureStartedAt, SealedAt: sealed.captureSealedAt,
			StopClaimID: sealed.stopClaimID, StopIntentDigest: sealed.stopIntentDigest, StopOperationID: sealed.stopOperationID,
			Snapshot: sealed.snapshot,
		})
	}
}

// stageStoppedObservedPreview coordinates a disposable lifecycle. commitStop
// must be the controller's STOP-only pinned observer/commit helper. The
// lifecycle still independently re-reads the authenticated committed proof
// before it takes the seal and invokes its sink. No DELETE or release path.
func stageStoppedObservedPreview(ctx context.Context, lifecycle *observedOwnerLifecycle, intent admission.NativeRetirementIntent, commitStop func(context.Context, string, string) error) error {
	if ctx == nil || ctx.Err() != nil || lifecycle == nil || commitStop == nil {
		return errObservedLifecycle
	}
	stage, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := lifecycle.requestObservedStop(stage, intent); err != nil {
		return err
	}
	defer lifecycle.close()
	lifecycle.mu.Lock()
	claim := lifecycle.stopClaim
	lifecycle.mu.Unlock()
	if !hash(claim) || commitStop(stage, intent.PermitID, claim) != nil || stage.Err() != nil {
		return errObservedLifecycle
	}
	return lifecycle.finishObservedLifecycle(stage)
}
