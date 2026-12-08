//go:build linux

package observerview

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
)

type pressurePollFixture struct {
	p       *PressurePoller
	ctx     context.Context
	cancel  context.CancelFunc
	wake    chan struct{}
	waiting chan struct{}
	done    chan struct{}
	calls   atomic.Int32
}

func newPressurePollFixture(t *testing.T, failSecond bool, reviewed ...bool) (*pressurePollFixture, *enrolledmonitoring.Projection) {
	t.Helper()
	opt, review, approve := pressureProjectionReview(t)
	approve()
	f := &pressurePollFixture{
		wake: make(chan struct{}, 1), waiting: make(chan struct{}, 1), done: make(chan struct{}),
	}
	f.ctx, f.cancel = context.WithCancel(context.Background())
	s, err := NewEnrolledPressureProjection(opt, review, pressureProjectionSampler(
		func(ctx context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
			call := f.calls.Add(1)
			var absent enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]
			if _, ok := ctx.Deadline(); !ok {
				return absent, errors.New("acquisition has no deadline")
			}
			if failSecond && call > 1 {
				return absent, enrolledmonitoring.ErrUnavailable
			}
			value := uint64(call - 1)
			return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{
				ObservedAt: time.Now(), Observer: opt.Observer,
				Value: hosthealth.HostPressureWireV1{BootID: opt.Observer.BootID, MemoryAvailableBytes: &value},
			}, nil
		}))
	if err != nil {
		f.cancel()
		t.Fatal(err)
	}
	f.p, err = NewPressurePoller(s)
	if err != nil {
		f.cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.cancel()
		awaitPressurePoll(t, f.done)
	})
	go func() {
		defer close(f.done)
		wait := func(ctx context.Context) bool {
			select {
			case f.waiting <- struct{}{}:
			case <-ctx.Done():
				return false
			}
			select {
			case <-f.wake:
				return ctx.Err() == nil
			case <-ctx.Done():
				return false
			}
		}
		if len(reviewed) > 0 && reviewed[0] {
			f.p.runCycle(f.ctx, wait, func(context.Context) error { approve(); return nil })
		} else {
			f.p.run(f.ctx, wait)
		}
	}()
	awaitPressurePoll(t, f.waiting)
	return f, review
}

func awaitPressurePoll(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(3 * time.Second):
		t.Fatal("pressure poller did not reach expected checkpoint")
	}
}

func TestPressurePollerPublishesOnceAndDropsReadingOnFailedPoll(t *testing.T) {
	f, _ := newPressurePollFixture(t, true)
	ctx := context.Background()
	for range 4 {
		v := f.p.View(ctx)
		reading, ok := v.Readings["memoryAvailableBytes"]
		if v.Status != "current" || !ok || reading != 0 || f.calls.Load() != 1 {
			t.Fatalf("passive view changed fixture or lost measured zero: %+v", v)
		}
	}
	f.wake <- struct{}{}
	awaitPressurePoll(t, f.waiting)
	if v := f.p.View(ctx); v.Status != "unavailable" || v.Readings != nil || f.calls.Load() != 2 {
		t.Fatalf("failed poll retained previous still-in-lease values: %+v", v)
	}
}

func TestPressurePollerUsesHeldExpiryAndLiveReviewWithoutPolling(t *testing.T) {
	f, review := newPressurePollFixture(t, false)
	ctx := context.Background()
	review.Withdraw()
	if v := f.p.View(ctx); v.Status != "unavailable" || v.Readings != nil || f.calls.Load() != 1 {
		t.Fatalf("withdrawal leaked a retained sample: %+v", v)
	}
	f.p.mu.Lock()
	f.p.held.lease.wallEnd = time.Now().UTC()
	f.p.mu.Unlock()
	if v := f.p.View(ctx); v.Status != "stale" || v.Readings != nil || f.calls.Load() != 1 {
		t.Fatalf("expired sample did not project as stale: %+v", v)
	}
}

func TestPressurePollerAllowsOneOwnerAndClearsOnCancellation(t *testing.T) {
	f, _ := newPressurePollFixture(t, false)
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.p.Run(f.ctx)
	}()
	awaitPressurePoll(t, done)
	if f.calls.Load() != 1 {
		t.Fatal("second Run started another acquisition")
	}
	f.cancel()
	if v := f.p.View(context.Background()); v.Status != "unavailable" || v.Readings != nil {
		t.Fatalf("cancellation exposed previously retained values: %+v", v)
	}
	awaitPressurePoll(t, f.done)
	f.p.mu.RLock()
	defer f.p.mu.RUnlock()
	if f.p.held != nil || f.p.owner != nil {
		t.Fatal("stopped scheduler left held data or ownership")
	}
}

func TestPressurePollerConstructorsShareOwnerAndFailedAcquisition(t *testing.T) {
	f, _ := newPressurePollFixture(t, true)
	other, err := NewPressurePoller(f.p.source)
	if err != nil || other != f.p {
		t.Fatalf("same projection did not return its one poller: %v", err)
	}
	// Copying the public handle also cannot fork its retention or owner lock.
	alias := *other
	if v := alias.View(context.Background()); v.Status != "current" {
		t.Fatalf("second handle lost the active poller's sample: %+v", v)
	}
	// The current owner is already waiting. A duplicate run must return
	// without sampling and, critically, without clearing the active sample.
	alias.run(f.ctx, func(context.Context) bool { return false })
	if f.calls.Load() != 1 || other.View(context.Background()).Status != "current" {
		t.Fatal("second handle created an independent worker or invalidated the first")
	}
	f.wake <- struct{}{}
	awaitPressurePoll(t, f.waiting)
	for _, p := range []*PressurePoller{f.p, other, &alias} {
		if v := p.View(context.Background()); v.Status != "unavailable" || v.Readings != nil {
			t.Fatalf("an alias kept a previous sample after acquisition failed: %+v", v)
		}
	}
}

func TestReviewedPressureCycleSerialAndClearsOnFailure(t *testing.T) {
	opt, review, approve := pressureProjectionReview(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var refreshes, samples int
	var events []string
	source, err := NewEnrolledPressureProjection(opt, review, pressureProjectionSampler(func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
		samples++
		events = append(events, "capture")
		n := uint64(9)
		return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{Observer: opt.Observer, ObservedAt: time.Now(),
			Value: hosthealth.HostPressureWireV1{BootID: opt.Observer.BootID, MemoryAvailableBytes: &n}}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	poller, err := NewPressurePoller(source)
	if err != nil {
		t.Fatal(err)
	}
	poller.runCycle(ctx, func(ctx context.Context) bool {
		if refreshes == 1 {
			if samples != 1 || poller.View(ctx).Stage != PressureCurrent {
				t.Fatal("approved refresh did not publish the capture")
			}
			return true
		}
		if samples != 1 || poller.View(ctx).Stage != PressureReviewUnavailable {
			t.Fatal("failed refresh kept readings or triggered a capture")
		}
		return false
	}, func(ctx context.Context) error {
		refreshes++
		events = append(events, "refresh")
		if waiting := poller.View(ctx); waiting.Status != "unavailable" || waiting.Stage != PressureAwaitingReview || waiting.Readings != nil {
			t.Fatal("old reading visible during refresh")
		}
		if refreshes == 1 {
			approve()
			return nil
		}
		return errors.New("review refused")
	})
	if len(events) != 3 || events[0] != "refresh" || events[1] != "capture" || events[2] != "refresh" ||
		poller.View(ctx).Status != "unavailable" || poller.View(ctx).Stage != "" {
		t.Fatalf("unexpected reviewed pressure lifecycle: %v", events)
	}
}

func TestReviewedPressureTriageConcurrentCancellation(t *testing.T) {
	opt, review, approve := pressureProjectionReview(t)
	started := make(chan struct{})
	release := make(chan struct{}, 1)
	defer func() {
		select {
		case release <- struct{}{}:
		default:
		}
	}()
	source, err := NewEnrolledPressureProjection(opt, review, pressureProjectionSampler(func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
		close(started)
		<-release
		return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{}, errors.New("private file path")
	}))
	if err != nil {
		t.Fatal(err)
	}
	poller, err := NewPressurePoller(source)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		poller.runCycle(ctx, func(context.Context) bool { return false }, func(context.Context) error {
			approve()
			return nil
		})
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("capture did not start")
	}
	view := poller.View(t.Context())
	cancel()
	release <- struct{}{}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("canceled worker did not finish")
	}
	if view.Stage != PressureAwaitingCapture || view.Status != "unavailable" || view.Readings != nil {
		t.Fatalf("uncommitted sample leaked during capture: %+v", view)
	}
	if view := poller.View(t.Context()); view.Stage != "" || view.Status != "unavailable" || view.Readings != nil {
		t.Fatalf("cancelled capture published a stage or reading: %+v", view)
	}
}

type pressureViewContext struct {
	context.Context
	first chan struct{}
}

func (c *pressureViewContext) Err() error {
	err := c.Context.Err()
	if c.first != nil {
		close(c.first)
		c.first = nil
	}
	return err
}

func TestReviewedPressureViewDiscardsStageIfCanceledWaitingForLock(t *testing.T) {
	poller := &PressurePoller{&pressurePollState{owner: t.Context(), stage: PressureAwaitingReview}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	initialCheck := make(chan struct{})
	read := &pressureViewContext{Context: ctx, first: initialCheck}
	result := make(chan PressureDashboardView, 1)
	poller.mu.Lock()
	go func() { result <- poller.View(read) }()
	<-initialCheck
	cancel()
	poller.mu.Unlock()
	if v := <-result; v.Stage != "" || v.Status != "unavailable" {
		t.Fatalf("canceled view published a stage: %+v", v)
	}
}

func TestPressurePollRejectsExpiredProofWithoutContextCancellation(t *testing.T) {
	opt, projection, approve := pressureProjectionReview(t)
	approve()
	var fresh atomic.Bool
	fresh.Store(true)
	ctx := observerlease.With(context.Background(), fresh.Load)
	s, err := NewEnrolledPressureProjection(opt, projection, pressureProjectionSampler(
		func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
			fresh.Store(false)
			v := uint64(64)
			return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{
				ObservedAt: time.Now(), Observer: opt.Observer,
				Value: hosthealth.HostPressureWireV1{BootID: opt.Observer.BootID, MemoryAvailableBytes: &v},
			}, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	s.poller.runCycleWithEvidence(ctx, func(context.Context) bool {
		t.Fatal("poll slept after losing authority")
		return false
	}, nil, func(context.Context, *HeldPressure) {
		t.Fatal("expired observation was forwarded to policy")
	})
	if ctx.Err() != nil || s.poller.View(context.Background()).Status != "unavailable" {
		t.Fatal("fixture did not isolate authority loss from cancellation")
	}
}
