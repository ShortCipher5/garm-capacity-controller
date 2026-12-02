//go:build linux

package nativecontrol

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

const (
	observedLifecycleStageLimit = 15 * time.Second
	observedStopReadCadence     = 200 * time.Millisecond
)

var errObservedLifecycle = errors.New("disposable observed owner lifecycle unavailable; no retry or release")

type observedLifecyclePhase uint8

const (
	observedLifecycleClosed observedLifecyclePhase = iota
	observedLifecycleActive
	observedLifecycleStopSubmitted
)

// Private sequencing for the disposable scenario. There is no production
// caller, endpoint, registration, new credential or fallback mutator.
type observedOwnerLifecycle struct {
	mu        sync.Mutex
	phase     observedLifecyclePhase
	stopClaim string
	ops       observedLifecycleOperations
	sink      func(context.Context, neutralSealedMeasurement) error
}

type observedStopKey struct {
	permit, envelope, parent, claim, intent, operation, domain, policy, resource, name string
}

type committedObservedStop struct {
	key      observedStopKey
	sequence int64
}

type observedStopConfirmation func(context.Context, observedStopKey) (committedObservedStop, bool, error)

// Called only with the original execution locked and its STOP checked.
func exactObservedStop(x *ownerExecution, z *ownerRetirementStep) observedStopKey {
	env := x.parent.Envelope
	return observedStopKey{env.PermitID, x.parent.EnvelopeDigest, x.parent.ClaimID, z.claim.ID,
		z.claim.IntentDigest, z.operation.OperationID(), env.DomainID, env.PolicyDigest,
		z.operation.ResourceID(), env.NativeName}
}

type observedLifecycleOperations struct {
	matchIntent func(admission.NativeRetirementIntent) bool
	seal        func() error
	sendStop    func(context.Context, admission.NativeRetirementIntent) (string, error)
	settled     func(context.Context, string) (observedStopKey, bool, error)
	confirmed   observedStopConfirmation
	take        func(observedStopKey) (neutralSealedMeasurement, error)
	revoke      func()
}

// Open only from the actual prequalified live launch capability. Merely
// knowing a permit or returning a valid-looking runner/epoch cannot create
// either a positive launch or a sampling owner. The returned handle consumes
// one existing owner slot and must be closed when a fixture abandons it.
// confirmed must be bound to the authenticated controller ledger reader, not
// owner readback. No production caller or transport is registered here.
func (o *executionOwner) openObservedLifecycle(ctx context.Context, permit string, launch admission.NativeCounterLaunch, confirmed observedStopConfirmation, sink func(context.Context, neutralSealedMeasurement) error) (*observedOwnerLifecycle, error) {
	if o == nil || ctx == nil || ctx.Err() != nil || !permitID(permit) || confirmed == nil || sink == nil {
		return nil, errObservedLifecycle
	}
	setup, cancel := context.WithTimeout(ctx, observedLifecycleStageLimit)
	defer cancel()
	h, err := o.beginRetainedCapture(setup, permit, launch)
	if err != nil {
		return nil, errObservedLifecycle
	}
	if setup.Err() != nil {
		h.revoke()
		return nil, errObservedLifecycle
	}
	return &observedOwnerLifecycle{
		phase: observedLifecycleActive,
		sink:  sink,
		ops: observedLifecycleOperations{
			matchIntent: func(in admission.NativeRetirementIntent) bool {
				x := h.execution
				x.mu.Lock()
				defer x.mu.Unlock()
				return in.PermitID == permit && retirementMatches(x, in)
			},
			seal: func() error { return h.sealBeforeStop(o) },
			sendStop: func(ctx context.Context, in admission.NativeRetirementIntent) (string, error) {
				return o.retire(ctx, in, admission.NativeRetireStop)
			},
			settled: func(ctx context.Context, claim string) (observedStopKey, bool, error) {
				return o.readObservedStop(ctx, h, claim)
			},
			confirmed: confirmed,
			take:      func(key observedStopKey) (neutralSealedMeasurement, error) { return h.takeAfterCleanStop(o, key) },
			revoke:    h.revoke,
		},
	}, nil
}

// requestObservedStop is explicit: opening or closing does not stop a guest.
// There is exactly one call to the existing authorized retirement flow (which
// still consumes the existing fresh ledger claim and checks the root fence).
// Any uncertain acknowledgement closes this scenario; never try STOP again.
func (l *observedOwnerLifecycle) requestObservedStop(ctx context.Context, in admission.NativeRetirementIntent) error {
	if l == nil || ctx == nil || ctx.Err() != nil {
		return errObservedLifecycle
	}
	stage, cancel := context.WithTimeout(ctx, observedLifecycleStageLimit)
	defer cancel()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.phase != observedLifecycleActive {
		return errObservedLifecycle
	}
	if stage.Err() != nil || !l.ops.matchIntent(in) || l.ops.seal() != nil || stage.Err() != nil {
		l.closeLocked()
		return errObservedLifecycle
	}
	claim, err := l.ops.sendStop(stage, in)
	if err != nil || stage.Err() != nil || !hash(claim) {
		l.closeLocked()
		return errObservedLifecycle
	}
	l.phase, l.stopClaim = observedLifecycleStopSubmitted, claim
	return nil
}

// finishObservedLifecycle does bounded read-only status polling on the exact
// STOP claim; accepted/pending is never handed off as success. It consumes the
// local seal before delivering to the trusted test sink. Sink failure or ACK
// loss intentionally never reopens this handle or triggers a second delivery.
func (l *observedOwnerLifecycle) finishObservedLifecycle(ctx context.Context) error {
	if l == nil || ctx == nil || ctx.Err() != nil {
		return errObservedLifecycle
	}
	stage, cancel := context.WithTimeout(ctx, observedLifecycleStageLimit)
	defer cancel()
	l.mu.Lock()
	if l.phase != observedLifecycleStopSubmitted {
		l.mu.Unlock()
		return errObservedLifecycle
	}
	sink := l.sink
	sample, err := l.waitAndTakeLocked(stage)
	l.closeLocked()
	l.mu.Unlock()
	if err != nil || stage.Err() != nil || sink(stage, sample) != nil {
		return errObservedLifecycle
	}
	return nil
}

func (l *observedOwnerLifecycle) waitAndTakeLocked(ctx context.Context) (neutralSealedMeasurement, error) {
	var local observedStopKey
	for ctx.Err() == nil {
		if local == (observedStopKey{}) {
			got, ready, err := l.ops.settled(ctx, l.stopClaim)
			if err != nil || ctx.Err() != nil {
				break
			}
			if ready {
				if got.claim != l.stopClaim {
					break
				}
				local = got
			}
		}
		if local != (observedStopKey{}) {
			proof, ready, err := l.ops.confirmed(ctx, local)
			if err != nil || ctx.Err() != nil {
				break
			}
			if ready {
				if proof.sequence <= 0 || proof.key != local {
					break
				}
				return l.ops.take(local)
			}
		}
		timer := time.NewTimer(observedStopReadCadence)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return neutralSealedMeasurement{}, errObservedLifecycle
}

// Read through the existing guarded native operation observer, including
// its check of the exact stopped resource UUID. An HTTP receipt, matching
// name or status from another known claim cannot substitute.
func (o *executionOwner) readObservedStop(ctx context.Context, h *retainedOwnerCapture, claim string) (observedStopKey, bool, error) {
	if o == nil || o.api == nil || ctx == nil || ctx.Err() != nil || h == nil || h.owner != o || !hash(claim) {
		return observedStopKey{}, false, errObservedLifecycle
	}
	o.mu.Lock()
	x := o.retirementSteps[claim]
	o.mu.Unlock()
	if x == nil || x != h.execution {
		return observedStopKey{}, false, errObservedLifecycle
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if !h.originalLocked() || x.retirement == nil || !x.retirement.stopUsed || x.retirement.deleteUsed ||
		!retirementMatches(x, x.retirement.intent) || x.retirement.stop == nil {
		return observedStopKey{}, false, errObservedLifecycle
	}
	step := x.retirement.stop
	h.mu.Lock()
	canRead := h.state.phase == captureSealed && h.state.currentAt(time.Now()) &&
		capturedStopMatches(step, h.permit, h.workload.ResourceID(), h.state.sealed, time.Now())
	h.mu.Unlock()
	if !canRead || step.claim.ID != claim || step.current.Outcome != "accepted" && step.current.Outcome != "succeeded" {
		return observedStopKey{}, false, errObservedLifecycle
	}
	observed, err := o.api.ObserveRetirementOperation(ctx, x.prepared, step.operation)
	if err != nil || ctx.Err() != nil || observed.OperationID() != step.operation.OperationID() ||
		observed.ResourceID() != h.workload.ResourceID() || observed.Step() != admission.NativeRetireStop {
		return observedStopKey{}, false, errObservedLifecycle
	}
	step.operation, step.current.Outcome = observed, observed.Outcome()
	switch step.current.Outcome {
	case "accepted":
		return observedStopKey{}, false, nil
	case "succeeded":
		return exactObservedStop(x, step), true, nil
	default:
		return observedStopKey{}, false, errObservedLifecycle
	}
}

func (l *observedOwnerLifecycle) close() {
	if l != nil {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.closeLocked()
	}
}

func (l *observedOwnerLifecycle) closeLocked() {
	if l.ops.revoke != nil {
		l.ops.revoke()
	}
	l.phase, l.stopClaim, l.sink, l.ops = observedLifecycleClosed, "", nil, observedLifecycleOperations{}
}
