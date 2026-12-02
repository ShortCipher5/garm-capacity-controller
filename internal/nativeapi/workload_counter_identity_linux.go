//go:build linux

package nativeapi

import (
	"context"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
)

// WorkloadCounterIdentity is the original running resource and its retained
// boot/process/cgroup evidence, independent of who ultimately runs a job.
// It does not authorize an allocation, user access or telemetry publication.
type WorkloadCounterIdentity struct {
	kernel            nativecapsule.CounterIdentity
	identity          Identity
	resource, name    string
	created, observed time.Time
}

func (w WorkloadCounterIdentity) ResourceID() string       { return w.resource }
func (w WorkloadCounterIdentity) Name() string             { return w.name }
func (w WorkloadCounterIdentity) DaemonIdentity() Identity { return w.identity }
func (w WorkloadCounterIdentity) CreatedAt() time.Time     { return w.created }
func (w WorkloadCounterIdentity) ObservedAt() time.Time    { return w.observed }
func (w WorkloadCounterIdentity) BootID() string           { return w.kernel.BootID() }
func (w WorkloadCounterIdentity) StartTicks() uint64       { return w.kernel.StartTicks() }
func (w WorkloadCounterIdentity) Current() bool            { return w.kernel.Current() }
func (w WorkloadCounterIdentity) OpenWorkload() (int, *os.File, error) {
	return w.kernel.OpenWorkload()
}

// WorkloadCgroupIdentity reads the original held workload descriptor, never a
// path, PID, or name supplied by a caller. No caller receives the descriptor.
func (w WorkloadCounterIdentity) WorkloadCgroupIdentity() (device, inode uint64, err error) {
	if !w.identity.Valid() || !w.Current() {
		return 0, 0, ErrNative
	}
	_, fd, err := w.OpenWorkload()
	if err != nil {
		return 0, 0, ErrNative
	}
	defer fd.Close()
	var stat unix.Stat_t
	if unix.Fstat(int(fd.Fd()), &stat) != nil || stat.Ino == 0 || !w.Current() {
		return 0, 0, ErrNative
	}
	return uint64(stat.Dev), uint64(stat.Ino), nil
}

// ObserveWorkloadCounterIdentity uses the two authenticated instance reads
// already required by ObserveGuestIncarnation. It cannot add a blocking Incus
// request to START settlement, or reconstruct a missing creation date.
func (c *Client) ObserveWorkloadCounterIdentity(ctx context.Context, p Prepared, g GuestIncarnation) (WorkloadCounterIdentity, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || g.client != c ||
		g.name != p.name || g.policy != c.PolicyDigest() || !uuid(g.resource) ||
		g.created.IsZero() || g.observed.IsZero() || !c.identity.Valid() {
		return WorkloadCounterIdentity{}, ErrNative
	}
	k, err := g.kernel.ObserveCounterIdentity(ctx)
	if err != nil {
		return WorkloadCounterIdentity{}, ErrNative
	}
	return WorkloadCounterIdentity{k, c.identity, g.resource, p.name, g.created, g.observed}, nil
}

func (c *Client) observeRunningResource(ctx context.Context, p Prepared) (string, time.Time, error) {
	if !c.matches(p) {
		return "", time.Time{}, ErrNative
	}
	raw, err := c.read(ctx, "/1.0/instances/"+p.name)
	if err != nil {
		return "", time.Time{}, err
	}
	id, err := parseInstance(raw, p, true)
	if err != nil {
		return "", time.Time{}, err
	}
	// A missing native creation timestamp withholds metrics only; existing
	// allocation and retirement validation must not regress.
	m, err := syncMetadata(raw)
	if err != nil {
		return id, time.Time{}, nil
	}
	value, err := field[string](m, "created_at")
	if err != nil {
		return id, time.Time{}, nil
	}
	return id, nativeCounterCreatedAt(value), nil
}

func nativeCounterCreatedAt(value string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || t.Year() < 2000 {
		return time.Time{}
	}
	return t.UTC()
}
