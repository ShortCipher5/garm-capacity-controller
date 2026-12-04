//go:build linux

package nativeapi

import (
	"context"
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
)

// GuestCounterWorkload ties the authenticated original Incus resource to
// the retained local counter witness. It never grants GARM registration,
// exclusive assignment, job-window coverage, or publication. It carries no
// creation timestamp: that requires separate authenticated resource evidence.
type GuestCounterWorkload struct {
	original GuestIncarnation
	policy   string
	daemon   Identity
	kernel   nativecapsule.CounterIdentity
}

// ObserveCounterWorkload uses this previously retained authenticated guest
// and an independently authorized borrowed proc root. No resource, PID, name,
// or path argument can replace the guest identity. The capsule proves the
// local numeric view and the exact original guest pidfd, with no new Incus
// query. The caller owns the root and a separate allocation/assignment lease.
func (g GuestIncarnation) ObserveCounterWorkload(ctx context.Context, procRoot *os.File) (GuestCounterWorkload, error) {
	if ctx == nil || ctx.Err() != nil || procRoot == nil || !guestCounterScope(g.client, g) {
		return GuestCounterWorkload{}, ErrNative
	}
	id, err := g.kernel.ObserveCounterIdentityInHeldProc(ctx, procRoot)
	if err != nil || ctx.Err() != nil {
		return GuestCounterWorkload{}, ErrNative
	}
	return GuestCounterWorkload{original: g, policy: g.policy, daemon: g.client.identity, kernel: id}, nil
}

func guestCounterScope(c *Client, g GuestIncarnation) bool {
	return c != nil && g.client == c && c.capsule != nil && uuid(g.resource) &&
		hash(g.policy) && g.policy == c.PolicyDigest() &&
		c.identity.Valid() && c.identity.DomainID() == g.DomainID()
}

func (w GuestCounterWorkload) ResourceID() string                { return w.original.resource }
func (w GuestCounterWorkload) PolicyDigest() string              { return w.policy }
func (w GuestCounterWorkload) DaemonIdentity() Identity          { return w.daemon }
func (w GuestCounterWorkload) BootID() string                    { return w.kernel.BootID() }
func (w GuestCounterWorkload) StartTicks() uint64                { return w.kernel.StartTicks() }
func (w GuestCounterWorkload) CgroupIdentity() (dev, ino uint64) { return w.kernel.CgroupIdentity() }

// Current checks capsule-local retention only; it is not a fresh Incus
// query or a substitute for the owner's independent running registration.
func (w GuestCounterWorkload) Current() bool { return w.kernel.Current() }

// CurrentFor lets a recipient with the exact retained client and original
// guest check scope and local kernel custody together. A separately opened
// client with the same labels is not the same owner; guest equality includes
// its retained kernel handle. This adds no allocation/assignment authority.
func (w GuestCounterWorkload) CurrentFor(c *Client, g GuestIncarnation) bool {
	return w.matchesRetainedGuest(c, g) && w.Current()
}

func (w GuestCounterWorkload) matchesRetainedGuest(c *Client, g GuestIncarnation) bool {
	return guestCounterScope(c, g) && w.original == g && w.policy == g.policy && w.daemon == c.identity
}

// OpenWorkload borrows no host authority. The duplicate is caller-owned,
// read-only, and must be closed on use, revocation, or any failed operation.
func (w GuestCounterWorkload) OpenWorkload(ctx context.Context) (int, *os.File, error) {
	pid, file, err := w.kernel.OpenWorkload(ctx)
	if err != nil {
		return 0, nil, ErrNative
	}
	return pid, file, nil
}
