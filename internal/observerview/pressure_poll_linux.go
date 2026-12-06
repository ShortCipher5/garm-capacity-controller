//go:build linux

package observerview

import (
	"context"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurehold"
)

// PressurePoller owns at most one held sample for its fixed projection. Only
// one background Run may be active. This is not a transport, a second review
// cache, or a route; View never starts acquisition.
type PressurePoller struct {
	*pressurePollState
}

// Copies of a poller handle must share both the lock and the retained sample.
type pressurePollState struct {
	source *EnrolledPressureProjection
	mu     sync.RWMutex
	owner  context.Context
	held   *HeldPressure
	stage  PressureStage
}

func NewPressurePoller(source *EnrolledPressureProjection) (*PressurePoller, error) {
	if source == nil || source.gate == nil || source.poller == nil {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	return source.poller, nil
}

// Run polls immediately, then waits the existing observer cadence after each
// completed acquisition. Capture owns the qualified twelve-second budget and
// its shorter parent deadline. There is no overlap, backlog or retry burst.
func (p *PressurePoller) Run(ctx context.Context) {
	p.run(ctx, waitPressureInterval)
}

// RunReviewed serializes a fresh authenticated review and a capture under
// this poller's existing single owner. A missing hook starts no worker.
func (p *PressurePoller) RunReviewed(ctx context.Context, refresh func(context.Context) error) {
	if refresh != nil {
		p.runCycleWithEvidence(ctx, waitPressureInterval, refresh, nil)
	}
}

func waitPressureInterval(ctx context.Context) bool {
	timer := time.NewTimer(hostInterval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return observerlease.Live(ctx)
	}
}

func (p *PressurePoller) run(ctx context.Context, wait func(context.Context) bool) {
	p.runCycle(ctx, wait, nil)
}

func (p *PressurePoller) runCycle(ctx context.Context, wait func(context.Context) bool, refresh func(context.Context) error) {
	p.runCycleWithEvidence(ctx, wait, refresh, nil)
}

// RunReviewedAdvisory feeds only already verified exact samples. Failed
// review and capture attempts break both streaks immediately.
func (p *PressurePoller) RunReviewedAdvisory(ctx context.Context, refresh func(context.Context) error, identity pressurehold.WindowIdentity, policy *pressurehold.InstalledPolicy) {
	if refresh == nil || policy == nil {
		return
	}
	p.runCycleWithEvidence(ctx, waitPressureInterval, refresh, func(ctx context.Context, h *HeldPressure) {
		var receipt *pressurehold.PressureReceipt
		if h != nil && h.psi != nil && h.source.config.Enrollment.HostID == identity.Host &&
			h.source.config.Observer.BootID == identity.BootID && h.View(ctx).Status == "current" {
			verified := *h.psi
			verified.Identity = identity
			receipt = &verified
		}
		_ = policy.Observe(ctx, receipt, time.Now())
	})
}

func (p *PressurePoller) runCycleWithEvidence(ctx context.Context, wait func(context.Context) bool, refresh func(context.Context) error, observe func(context.Context, *HeldPressure)) {
	if p == nil || p.pressurePollState == nil || p.source == nil || !observerlease.Live(ctx) {
		return
	}
	p.mu.Lock()
	if p.owner != nil {
		p.mu.Unlock()
		return
	}
	p.owner = ctx
	if refresh != nil {
		p.stage = PressureAwaitingReview
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.held = nil
		p.owner = nil
		p.stage = ""
		p.mu.Unlock()
	}()

	for observerlease.Live(ctx) {
		var h *HeldPressure
		var err error
		var stage PressureStage
		if refresh != nil {
			// No old value while independent authorities are being consulted.
			p.mu.Lock()
			p.held = nil
			p.stage = PressureAwaitingReview
			p.mu.Unlock()
			err = refresh(ctx)
			stage = PressureReviewUnavailable
		}
		if err == nil && observerlease.Live(ctx) {
			if refresh != nil {
				p.mu.Lock()
				p.stage = PressureAwaitingCapture
				p.mu.Unlock()
				stage = PressureCaptureUnavailable
			}
			h, err = p.source.Capture(ctx)
			if refresh != nil && h != nil && err == nil {
				stage = PressureCurrent
			}
		}
		p.mu.Lock()
		// Uncertain/malformed/cancelled reads supersede any previous value,
		// even if that value's old review lease has not yet expired.
		if err != nil || !observerlease.Live(ctx) {
			h = nil
		}
		if !observerlease.Live(ctx) {
			stage = ""
		}
		p.held, p.stage = h, stage
		p.mu.Unlock()
		if observe != nil && observerlease.Live(ctx) {
			observe(ctx, h)
		}
		if !observerlease.Live(ctx) || !wait(ctx) {
			return
		}
	}
}

// View projects only information which is current at this read. Keep the
// retention lock through the local check so invalidation and replacement
// cannot publish a superseded pointer. This is not a serialization lease.
func (p *PressurePoller) View(ctx context.Context) PressureDashboardView {
	unavailable := PressureDashboardView{Status: "unavailable"}
	if p == nil || p.pressurePollState == nil || !observerlease.Live(ctx) {
		return unavailable
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !observerlease.Live(ctx) || p.owner == nil || !observerlease.Live(p.owner) {
		return unavailable
	}
	if p.held == nil {
		unavailable.Stage = p.stage
		return unavailable
	}
	v := p.held.View(ctx)
	if !observerlease.Live(p.owner) || !observerlease.Live(ctx) {
		return unavailable
	}
	if p.stage != "" {
		switch v.Status {
		case "current":
			v.Stage = PressureCurrent
		case "stale":
			v.Stage = PressureStale
		default:
			v.Stage = PressureReviewUnavailable
		}
	}
	return v
}
