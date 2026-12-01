//go:build linux

package nativecontrol

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
)

// observeOriginalProtectedLaunch is a disposable-only readback seam. It
// obtains the actual opaque launch proof on the owner that performed the
// guarded START, never reconstructing that proof from names or receipt data.
// This is not a route, a producer, or a native lifecycle mutation.
func (o *executionOwner) observeOriginalProtectedLaunch(ctx context.Context, permit string) (nativeapi.ProtectedLaunchObservation, error) {
	var none nativeapi.ProtectedLaunchObservation
	if o == nil || o.api == nil || ctx == nil || ctx.Err() != nil || !permitID(permit) {
		return none, errObservedLifecycle
	}
	// The clock may stop setup but must not cancel the observation returned to
	// admission: the opaque readback already owns its short freshness window.
	deadline, bounded := ctx.Deadline()
	if !bounded || time.Until(deadline) > observedLifecycleStageLimit {
		return none, errObservedLifecycle
	}
	x := o.captureExecution(permit)
	if x == nil {
		return none, errObservedLifecycle
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	w := x.counterWorkload
	resource := w.ResourceID()
	env := x.parent.Envelope
	if ctx.Err() != nil || resource == "" || x.retirement != nil || x.retainedCounters != nil ||
		env.PermitID != permit || env.DomainID != w.DaemonIdentity().DomainID() || env.NativeName != w.Name() ||
		env.PolicyDigest != o.api.PolicyDigest() || x.create == nil || x.start == nil ||
		x.create.current.Outcome != "succeeded" || x.start.current.Outcome != "succeeded" ||
		x.create.current.ResourceID != resource || x.start.current.ResourceID != resource ||
		x.bootstrapRecord.Outcome != "verified" || x.bootstrapRecord.ResourceID != resource ||
		x.bootstrapRecord.EnvelopeDigest != x.parent.EnvelopeDigest {
		return none, errObservedLifecycle
	}
	observation, err := o.api.ObserveProtectedLaunchIntent(ctx, x.prepared, w)
	if err != nil {
		return none, errObservedLifecycle
	}
	facts, ok := observation.Facts()
	if !ok || !usableLaunchForCapture(facts, w, x.bootstrapRecord.LaunchSHA256) {
		return none, errObservedLifecycle
	}
	return observation, nil
}
