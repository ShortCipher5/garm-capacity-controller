//go:build linux

package nativecontrol

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
)

// These fixture operations exercise ordering only. Nothing here fabricates an
// authenticated launch capability, native operation, receipt, or live STOP.
type observedLifecycleFixture struct {
	lifecycle                                                *observedOwnerLifecycle
	intent                                                   admission.NativeRetirementIntent
	trace                                                    []string
	sent, observed, committed, consumed, delivered, revoked  int
	sealError, stopError, observeError, takeError, sinkError bool
	cancelObserver                                           context.CancelFunc
}

var fixtureStopKey = observedStopKey{claim: fixtureLifecycleClaim, operation: "original-op"}

const fixtureLifecycleClaim = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func fixtureObservedLifecycle() *observedLifecycleFixture {
	f := &observedLifecycleFixture{
		intent: admission.NativeRetirementIntent{PermitID: strings.Repeat("b", 32), ResourceID: "original-fixture"},
	}
	f.lifecycle = &observedOwnerLifecycle{
		phase: observedLifecycleActive,
		ops: observedLifecycleOperations{
			matchIntent: func(intent admission.NativeRetirementIntent) bool {
				f.trace = append(f.trace, "match")
				return intent == f.intent
			},
			seal: func() error {
				f.trace = append(f.trace, "seal")
				if f.sealError {
					return ErrControl
				}
				return nil
			},
			sendStop: func(ctx context.Context, _ admission.NativeRetirementIntent) (string, error) {
				f.trace = append(f.trace, "stop")
				f.sent++
				if _, ok := ctx.Deadline(); !ok || f.stopError {
					return fixtureLifecycleClaim, ErrControl
				}
				return fixtureLifecycleClaim, nil
			},
			settled: func(ctx context.Context, claim string) (observedStopKey, bool, error) {
				f.trace = append(f.trace, "observe")
				f.observed++
				if f.cancelObserver != nil {
					f.cancelObserver()
					return observedStopKey{}, false, nil
				}
				if _, ok := ctx.Deadline(); !ok || f.observeError || claim != fixtureLifecycleClaim {
					return observedStopKey{}, false, ErrControl
				}
				return fixtureStopKey, f.observed >= 2, nil
			},
			confirmed: func(ctx context.Context, key observedStopKey) (committedObservedStop, bool, error) {
				f.trace = append(f.trace, "commit")
				f.committed++
				return committedObservedStop{key: key, sequence: 9}, true, ctx.Err()
			},
			take: func(key observedStopKey) (neutralSealedMeasurement, error) {
				f.trace = append(f.trace, "take")
				f.consumed++
				if f.takeError || key != fixtureStopKey {
					return neutralSealedMeasurement{}, ErrControl
				}
				return neutralSealedMeasurement{initial: nativeapi.ProtectedLaunchFacts{ResourceID: "original-fixture"}, stopClaimID: key.claim}, nil
			},
			revoke: func() { f.revoked++; f.trace = append(f.trace, "revoke") },
		},
		sink: func(ctx context.Context, m neutralSealedMeasurement) error {
			f.trace = append(f.trace, "consume")
			f.delivered++
			if f.sinkError || m.initial.ResourceID != "original-fixture" || m.stopClaimID != fixtureLifecycleClaim {
				return ErrControl
			}
			return ctx.Err()
		},
	}
	return f
}

func TestObservedOwnerLifecyclePreservesOrderingAndAtMostOneSink(t *testing.T) {
	f := fixtureObservedLifecycle()
	l := f.lifecycle
	ctx := context.Background()
	if l.finishObservedLifecycle(ctx) == nil || len(f.trace) != 0 {
		t.Fatal("dispatched without explicit STOP")
	}
	if l.requestObservedStop(ctx, f.intent) != nil || l.requestObservedStop(ctx, f.intent) == nil {
		t.Fatal("failed to enforce one explicit guarded STOP")
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if l.finishObservedLifecycle(ctx) == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	l.close()
	if wins.Load() != 1 || f.sent != 1 || f.consumed != 1 || f.delivered != 1 || f.revoked != 1 ||
		!reflect.DeepEqual(f.trace, []string{"match", "seal", "stop", "observe", "observe", "commit", "take", "revoke", "consume"}) {
		t.Fatalf("unexpected repeated or reordered owner lifecycle: %v", f.trace)
	}
}

func TestObservedOwnerLifecycleRefusesReplacementAndNeverRepeatsUncertainStop(t *testing.T) {
	for _, tc := range []struct {
		name                                        string
		change                                      func(*observedLifecycleFixture, *admission.NativeRetirementIntent)
		strictStopFailure, reachedTake, reachedSink bool
	}{
		{"different intent", func(_ *observedLifecycleFixture, i *admission.NativeRetirementIntent) { i.ResourceID = "replacement" }, true, false, false},
		{"loss before seal", func(f *observedLifecycleFixture, _ *admission.NativeRetirementIntent) { f.sealError = true }, true, false, false},
		{"lost STOP acknowledgement", func(f *observedLifecycleFixture, _ *admission.NativeRetirementIntent) { f.stopError = true }, true, false, false},
		{"replaced before terminal read", func(f *observedLifecycleFixture, _ *admission.NativeRetirementIntent) { f.observeError = true }, false, false, false},
		{"ownership lost even after terminal read", func(f *observedLifecycleFixture, _ *admission.NativeRetirementIntent) { f.takeError = true }, false, true, false},
		{"lost sink acknowledgement", func(f *observedLifecycleFixture, _ *admission.NativeRetirementIntent) { f.sinkError = true }, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixtureObservedLifecycle()
			ctx := context.Background()
			in := f.intent
			tc.change(f, &in)
			if err := f.lifecycle.requestObservedStop(ctx, in); (err != nil) != tc.strictStopFailure {
				t.Fatalf("unexpected STOP result: %v", err)
			}
			for range 3 {
				if f.lifecycle.finishObservedLifecycle(ctx) == nil || f.lifecycle.requestObservedStop(ctx, in) == nil {
					t.Fatal("replayed failed/uncertain scenario")
				}
			}
			f.lifecycle.close()
			if f.sent > 1 || f.observed > 2 || f.revoked != 1 || (f.consumed == 1) != tc.reachedTake || (f.delivered == 1) != tc.reachedSink {
				t.Fatalf("invalid consumption or retry count: %v", f.trace)
			}
		})
	}
}

func TestObservedOwnerLifecyclePendingCancelCannotDeliver(t *testing.T) {
	f := fixtureObservedLifecycle()
	if f.lifecycle.requestObservedStop(context.Background(), f.intent) != nil {
		t.Fatal("fixture could not start STOP")
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.cancelObserver = cancel
	start := time.Now()
	if err := f.lifecycle.finishObservedLifecycle(ctx); !errors.Is(err, errObservedLifecycle) ||
		f.observed != 1 || f.consumed != 0 || f.delivered != 0 || f.revoked != 1 {
		t.Fatalf("pending/cancelled stop advanced: %v / %v", err, f.trace)
	}
	if time.Since(start) >= observedLifecycleStageLimit {
		t.Fatal("did not promptly exit on cancellation")
	}
}

func TestObservedLifecycleProductionAdapterWillNotInventLaunchOrAdoptStop(t *testing.T) {
	id := strings.Repeat("a", 32)
	ctx := context.Background()
	o := &executionOwner{api: new(nativeapi.Client), permits: map[string]*ownerExecution{id: {}}, retirementSteps: map[string]*ownerExecution{fixtureLifecycleClaim: {}}}
	sink := func(context.Context, neutralSealedMeasurement) error {
		t.Fatal("no live launch or original STOP was available")
		return nil
	}
	if l, err := o.openObservedLifecycle(ctx, id, admission.NativeCounterLaunch{}, func(context.Context, observedStopKey) (committedObservedStop, bool, error) {
		return committedObservedStop{}, false, nil
	}, sink); err == nil || l != nil {
		t.Fatal("constructed from an unqualified launch")
	}
	x := o.permits[id]
	if x.retainedCounters == nil {
		t.Fatal("original refused capture did not irrevocably claim slot")
	}
	if _, got, err := o.readObservedStop(ctx, x.retainedCounters, fixtureLifecycleClaim); err == nil || got {
		t.Fatal("accepted STOP from a different execution")
	}
	if _, got, err := o.readObservedStop(ctx, x.retainedCounters, strings.Repeat("b", 64)); err == nil || got {
		t.Fatal("accepted an absent STOP")
	}
	if l, err := o.openObservedLifecycle(ctx, id, admission.NativeCounterLaunch{}, func(context.Context, observedStopKey) (committedObservedStop, bool, error) {
		return committedObservedStop{}, false, nil
	}, sink); err == nil || l != nil {
		t.Fatal("reopened refused capture")
	}
}

func TestObservedOwnerLifecycleRequiresExactControllerCommit(t *testing.T) {
	for _, mode := range []string{"pending then exact", "wrong operation", "no durable sequence", "canceled while pending"} {
		t.Run(mode, func(t *testing.T) {
			f := fixtureObservedLifecycle()
			l := f.lifecycle
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			l.ops.confirmed = func(_ context.Context, key observedStopKey) (committedObservedStop, bool, error) {
				f.committed++
				switch mode {
				case "pending then exact":
					if f.committed == 1 {
						return committedObservedStop{}, false, nil
					}
				case "wrong operation":
					key.operation = "replacement-op"
				case "no durable sequence":
					return committedObservedStop{key: key}, true, nil
				case "canceled while pending":
					cancel()
					return committedObservedStop{}, false, nil
				}
				return committedObservedStop{key: key, sequence: 1}, true, nil
			}
			if err := l.requestObservedStop(ctx, f.intent); err != nil {
				t.Fatal(err)
			}
			err := l.finishObservedLifecycle(ctx)
			passed := mode == "pending then exact"
			if (err == nil) != passed || (f.consumed == 1) != passed || (f.delivered == 1) != passed || f.sent != 1 {
				t.Fatalf("proof sequencing: err=%v stop=%d take=%d sink=%d", err, f.sent, f.consumed, f.delivered)
			}
			if l.finishObservedLifecycle(context.Background()) == nil || f.sent != 1 {
				t.Fatal("reopened STOP")
			}
		})
	}
}
