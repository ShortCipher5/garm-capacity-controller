//go:build linux

package observerview

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
)

const heldMonitorReadBudget = 100 * time.Millisecond

// CurrentHeldMonitorObservation is an owner-side read, not a credential or a
// transport. A caller must already be authorized by an independent local peer
// boundary for this exact enrollment, role and immutable review generation.
// Do not pass browser-selected scope, dashboard identity, IPs or labels here.
// It retains no second cache, never collects, and exposes only the receipt
// timestamp, no sample values, boot identity, keys or history. A successful
// read is evidence at this cutoff, not a renewable lease or placement permit.
func (p *PressurePoller) CurrentHeldMonitorObservation(ctx context.Context, expected enrolledmonitoring.OptIn, generation uint64) (time.Time, error) {
	if p == nil || p.pressurePollState == nil || !observerlease.Live(ctx) || generation == 0 ||
		!expected.Enabled || expected.Observer.Role != enrolledmonitoring.PressureObserverRole ||
		expected.Observer.Mode != enrolledmonitoring.PressureObserverMode {
		return time.Time{}, enrolledmonitoring.ErrUnavailable
	}
	ctx, stop := context.WithTimeout(ctx, heldMonitorReadBudget)
	defer stop()
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !observerlease.Live(ctx) || !observerlease.Live(p.owner) || p.stage != PressureCurrent ||
		p.source == nil || p.source.config != expected || p.held == nil ||
		p.held.source != p.source || p.held.generation != generation {
		return time.Time{}, enrolledmonitoring.ErrUnavailable
	}
	// Reuse the existing held-sample and local signed review checks. The
	// dashboard projection remains private here; only its time is returned.
	v := p.held.View(ctx)
	if v.Status != "current" || v.LastObservedAt == nil || v.LastObservedAt.IsZero() ||
		!observerlease.Live(ctx) || !observerlease.Live(p.owner) {
		return time.Time{}, enrolledmonitoring.ErrUnavailable
	}
	return *v.LastObservedAt, nil
}
