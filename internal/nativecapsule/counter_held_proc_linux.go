//go:build linux

package nativecapsule

import (
	"context"
	"os"
)

// ObserveCounterIdentityInHeldProc is the read-only package boundary for a
// retained guest and an independently authorized local procfs root. It does
// not reopen or discover the guest. It qualifies the root's numeric PID view
// before checking the original guest pidfd through that same held root.
// The root is borrowed and must remain open for the lifetime of the witness.
// No runtime caller supplies that root by default.
func (g GuestKernel) ObserveCounterIdentityInHeldProc(ctx context.Context, root *os.File) (CounterIdentity, error) {
	if !counterProcBridgeActive(ctx) || g.state == nil || root == nil {
		return CounterIdentity{}, ErrCapsule
	}
	// Refuse missing/closed retained state before any procfs IO.
	g.state.mu.Lock()
	_, live := counterProcGuestLocked(g.state)
	g.state.mu.Unlock()
	if !live {
		return CounterIdentity{}, ErrCapsule
	}
	view, err := qualifyProcPIDView(ctx, root)
	if err != nil {
		return CounterIdentity{}, ErrCapsule
	}
	return g.observeCounterIdentityInProcView(ctx, view)
}
