//go:build linux

package nativecontrol

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
)

func retainedStateFixture() (retainedCaptureState, jobcounters.ProvisionalSnapshot, time.Time) {
	begin := time.Now()
	now := begin.Add(30 * time.Second)
	s := retainedCaptureState{phase: captureActive, began: begin, expires: begin.Add(ownerCaptureLifetime)}
	cpu := uint64(15)
	p := jobcounters.ProvisionalSnapshot{Points: []jobcounters.Point{
		{Before: begin.UTC(), After: begin.Add(time.Millisecond).UTC(), CPUNanos: &cpu},
		{Before: now.Add(-time.Millisecond).UTC(), After: now.UTC(), CPUNanos: &cpu},
	}}
	return s, p, now
}

func TestRetainedSealOnceAndConsumesWithoutRefresh(t *testing.T) {
	s, points, now := retainedStateFixture()
	if _, ok := s.takeAt(now); ok {
		t.Fatal("unsealed samples transferred")
	}
	if !s.sealAt(now, points) || s.expires.Sub(now) != ownerSealLifetime {
		t.Fatal("seal did not set one bounded validity")
	}
	if s.sealAt(now.Add(time.Second), points) {
		t.Fatal("sealed series could be overwritten or renewed")
	}
	got, ok := s.takeAt(now.Add(time.Second))
	if !ok || len(got.Points) != 2 || len(s.samples.Points) != 0 || s.phase != captureConsumed {
		t.Fatal("sealed data not transferred once")
	}
	if out, ok := s.takeAt(now.Add(2 * time.Second)); ok || len(out.Points) > 0 {
		t.Fatal("capture could transfer twice")
	}
}

func TestRetainedSealRejectsTimeLossAndUnboundedOrDroppedSamples(t *testing.T) {
	for _, name := range []string{"expired", "regressed", "evicted", "missing time", "prior to owner", "future point", "insufficient", "oversized", "revoked"} {
		t.Run(name, func(t *testing.T) {
			s, points, now := retainedStateFixture()
			switch name {
			case "expired":
				now = s.expires
			case "regressed":
				now = s.began.Add(-time.Nanosecond)
			case "evicted":
				points.Truncated = true
			case "missing time":
				points.Points[1].After = time.Time{}
			case "prior to owner":
				points.Points[0].Before = s.began.UTC().Add(-time.Nanosecond)
			case "future point":
				points.Points[1].After = now.UTC().Add(time.Nanosecond)
			case "insufficient":
				points.Points = points.Points[:1]
			case "oversized":
				points.Points = make([]jobcounters.Point, 500)
			case "revoked":
				s.phase = captureRevoked
			}
			if s.sealAt(now, points) || len(s.samples.Points) > 0 {
				t.Fatal("unavailable or misclocked input yielded a seal")
			}
		})
	}
	s, points, now := retainedStateFixture()
	if !s.sealAt(now, points) {
		t.Fatal("fixture failed")
	}
	if got, ok := s.takeAt(now.Add(ownerSealLifetime)); ok || len(got.Points) > 0 {
		t.Fatal("expired seal waived the deadline")
	}
}

func TestRetainedLaunchIdentityUsesEpochNotNames(t *testing.T) {
	start := time.Now().UTC()
	d := strings.Repeat("a", 64)
	f := nativeapi.ProtectedLaunchFacts{ResourceID: "resource", NativeName: "runner", DomainID: "domain", BootID: "boot", StartTicks: 32, CgroupDevice: 0, CgroupInode: 991, ManifestSHA256: d, RunnerAgentID: 81, IntentAt: start, ReadAt: start.Add(time.Second)}
	match := func(x nativeapi.ProtectedLaunchFacts) bool {
		return launchMatchesRetained(x, "resource", "runner", "domain", "boot", 32, 0, 991, start, d)
	}
	if !match(f) {
		t.Fatal("exact corroborated launch rejected")
	}
	for _, change := range []func(*nativeapi.ProtectedLaunchFacts){
		func(v *nativeapi.ProtectedLaunchFacts) { v.ResourceID = "replacement" },
		func(v *nativeapi.ProtectedLaunchFacts) { v.BootID = "restarted" },
		func(v *nativeapi.ProtectedLaunchFacts) { v.StartTicks++ },
		func(v *nativeapi.ProtectedLaunchFacts) { v.CgroupDevice++ },
		func(v *nativeapi.ProtectedLaunchFacts) { v.CgroupInode++ },
		func(v *nativeapi.ProtectedLaunchFacts) { v.CgroupInode = 0 },
		func(v *nativeapi.ProtectedLaunchFacts) { v.ManifestSHA256 = strings.Repeat("b", 64) },
		func(v *nativeapi.ProtectedLaunchFacts) { v.RunnerAgentID = 0 },
	} {
		x := f
		change(&x)
		if match(x) {
			t.Fatal("same name disguised a replaced launch")
		}
	}
}
func TestRetainedOwnerLifetimeIndependentOfRPCAndBounded(t *testing.T) {
	began := time.Now()
	request, dropRequest := context.WithCancel(context.Background())
	life, finish := newOwnerCounterLifetime(began)
	defer finish()
	dropRequest()
	deadline, ok := life.Deadline()
	if request.Err() == nil || life.Err() != nil || !ok || !deadline.Equal(began.Add(ownerCaptureLifetime)) {
		t.Fatal("capture lost RPC independence or a finite deadline")
	}
	finish()
	if life.Err() != context.Canceled {
		t.Fatal("explicit owner revocation did not cancel capture")
	}
}

func TestRetainedOwnerPermanentlyRefusesUncorroboratedOrReplacement(t *testing.T) {
	permit := strings.Repeat("a", 32)
	x := &ownerExecution{}
	o := &executionOwner{permits: map[string]*ownerExecution{permit: x}}
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, err := o.beginRetainedCapture(context.Background(), permit, admission.NativeCounterLaunch{})
			if h != nil || !errors.Is(err, ErrControl) {
				t.Error("unminted launch was accepted")
			}
		}()
	}
	wg.Wait()
	h := x.retainedCounters
	if h == nil || h.state.phase != captureRevoked {
		t.Fatal("refused attempt did not permanently consume original slot")
	}
	if err := h.sealBeforeStop(o); err == nil {
		t.Fatal("revoked original could seal")
	}
	if _, err := h.takeAfterCleanStop(o, observedStopKey{claim: strings.Repeat("a", 64)}); err == nil {
		t.Fatal("revoked original could transfer")
	}
	if capturedStopMatches(&ownerRetirementStep{}, "a", "b", time.Now(), time.Now()) || capturedStopMatches(nil, "a", "b", time.Now(), time.Now()) {
		t.Fatal("missing exact STOP was interpreted as a clean stop")
	}
}

func TestRetainedInitialTimerRefusesExpiredOrNonMonotonicSetup(t *testing.T) {
	for _, mode := range []string{"expired during open", "no monotonic budget", "cancelled lifetime", "unbounded lifetime", "wrong deadline", "valid"} {
		t.Run(mode, func(t *testing.T) {
			begin := time.Now()
			h := retainedOwnerCapture{state: retainedCaptureState{phase: captureActive, began: begin, expires: begin.Add(time.Minute)}}
			deadline := h.state.expires
			if mode == "wrong deadline" {
				deadline = deadline.Add(time.Second)
			}
			life, cancel := context.WithDeadline(context.Background(), deadline)
			defer cancel()
			if mode == "unbounded lifetime" {
				life = context.Background()
			}
			now := begin.Add(time.Second)
			switch mode {
			case "expired during open":
				now = h.state.expires
			case "no monotonic budget":
				now = now.Round(0)
			case "cancelled lifetime":
				cancel()
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			defer h.revokeLocked()
			ok := h.installInitialTimerLocked(life, now)
			if ok != (mode == "valid") || (h.timer != nil) != ok {
				t.Fatal("unexpected initial timer installation", mode)
			}
		})
	}
}
