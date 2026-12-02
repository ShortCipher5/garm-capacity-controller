//go:build linux

package nativecontrol

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
)

// observedOriginalOwnerCapability is private and currently uncalled. It
// establishes only a current association for qualification diagnostics, not
// admission, capture consumption or runtime authority.
type observedOriginalOwnerCapability struct {
	current func(context.Context) bool
}

func (c observedOriginalOwnerCapability) valid(ctx context.Context) bool {
	return ctx != nil && ctx.Err() == nil && c.current != nil && c.current(ctx)
}

func (o *executionOwner) verifyOriginalPreviewOwner(ctx context.Context, store *admission.SQLiteStore, permit string, original admission.NativeCounterRegistration, runtime *nativecapsule.Running, egress nativeegress.Birth) (observedOriginalOwnerCapability, error) {
	var none observedOriginalOwnerCapability
	if ctx == nil || ctx.Err() != nil || o == nil || o.api == nil || store == nil ||
		store.RuntimeLineageBound() || !permitID(permit) || !original.MatchesDisposablePreview(store, permit) || runtime == nil || runtime.BirthID() == "" {
		return none, errObservedLifecycle
	}
	deadline, bounded := ctx.Deadline()
	if !bounded || time.Until(deadline) > observedLifecycleStageLimit {
		return none, errObservedLifecycle
	}
	x := o.captureExecution(permit)
	if x == nil {
		return none, errObservedLifecycle
	}
	api := o.api
	if api.VerifyDisposableOwnerRuntime(ctx, runtime, egress) != nil {
		return none, errObservedLifecycle
	}
	observation, err := o.observeOriginalProtectedLaunch(ctx, permit)
	if err != nil {
		return none, errObservedLifecycle
	}
	launch, err := store.CorroborateCounterLaunch(ctx, original, observation)
	if err != nil {
		return none, errObservedLifecycle
	}
	c := observedOriginalOwnerCapability{current: func(now context.Context) bool {
		now, cancel := context.WithDeadline(now, deadline)
		defer cancel()
		if ctx.Err() != nil || now.Err() != nil || o.api != api ||
			o.captureExecution(permit) != x || api.VerifyDisposableOwnerRuntime(now, runtime, egress) != nil {
			return false
		}
		// Corroboration also rechecks original registration and terminal ledger
		// fencing. Do not take execution locks while reading SQLite.
		fresh, err := store.CorroborateCounterLaunch(now, original, observation)
		a, aOK := launch.Facts()
		b, bOK := fresh.Facts()
		if err != nil || !aOK || !bOK || a != b {
			return false
		}
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.retirement != nil || x.retainedCounters != nil || x.parent.Envelope.PermitID != permit ||
			x.create == nil || x.start == nil || x.create.current.Outcome != "succeeded" || x.start.current.Outcome != "succeeded" ||
			x.create.current.ResourceID != a.ResourceID || x.start.current.ResourceID != a.ResourceID ||
			x.bootstrapRecord.Outcome != "verified" || x.bootstrapRecord.ResourceID != a.ResourceID ||
			x.bootstrapRecord.EnvelopeDigest != x.parent.EnvelopeDigest || now.Err() != nil || ctx.Err() != nil {
			return false
		}
		return usableLaunchForCapture(a, x.counterWorkload, x.bootstrapRecord.LaunchSHA256)
	}}
	if !c.valid(ctx) {
		return none, errObservedLifecycle
	}
	return c, nil
}
