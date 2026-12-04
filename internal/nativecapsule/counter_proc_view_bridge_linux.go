//go:build linux

package nativecapsule

import (
	"context"
	"time"
)

// counterProcGuest retains no new process authority: it snapshots the exact
// kernel objects already retained by GuestKernel. It has no PID discovery.
type counterProcGuest struct {
	state                     *guestKernel
	owner                     *Running
	pid, pidfd, pidns, cgroup int
}

// counterProcGuestLocked is called only while s.mu prevents descriptor close.
func counterProcGuestLocked(s *guestKernel) (counterProcGuest, bool) {
	if s == nil || s.closed || s.owner == nil || s.pid <= 1 || s.pidfd < 0 ||
		s.pidns < 0 || s.cgroup < 0 || s.pidfd == s.pidns || s.pidfd == s.cgroup || s.pidns == s.cgroup {
		return counterProcGuest{}, false
	}
	return counterProcGuest{s, s.owner, s.pid, s.pidfd, s.pidns, s.cgroup}, true
}

func counterProcBridgeActive(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	due, bounded := ctx.Deadline()
	return !bounded || time.Now().Before(due)
}

// observeCounterIdentityInProcView limits the counter witness to a qualified
// numeric proc view that positively recognizes this original guest pidfd. Both
// sides use the same held proc root. A close/replacement cannot fall back to a
// process number, name, or ambient view. No installed caller is added here.
func (g GuestKernel) observeCounterIdentityInProcView(ctx context.Context, view qualifiedProcPIDView) (CounterIdentity, error) {
	if !counterProcBridgeActive(ctx) || g.state == nil || view.root == nil {
		return CounterIdentity{}, ErrCapsule
	}
	s := g.state
	s.mu.Lock()
	before, valid := counterProcGuestLocked(s)
	ready := valid && counterProcBridgeActive(ctx) && view.matchesGuestPID(ctx, before.pidfd, before.pid)
	s.mu.Unlock()
	if !ready || !counterProcBridgeActive(ctx) {
		return CounterIdentity{}, ErrCapsule
	}
	// The capsule witness owns its own lock. Reenter the same guest's lock
	// afterwards; neither it nor this bridge republishes a closed guest.
	id, err := g.ObserveCounterIdentity(ctx, view.root)
	if err != nil || !counterProcBridgeActive(ctx) {
		return CounterIdentity{}, ErrCapsule
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	after, valid := counterProcGuestLocked(s)
	c := id.state
	if !valid || after != before || c == nil || c.guest != s || c.procRoot != view.root ||
		c.procKey.dev != view.key.dev || c.procKey.ino != view.key.ino || !counterProcBridgeActive(ctx) ||
		!c.currentLocked(ctx) || !view.matchesGuestPID(ctx, after.pidfd, after.pid) || !counterProcBridgeActive(ctx) {
		return CounterIdentity{}, ErrCapsule
	}
	return id, nil
}
