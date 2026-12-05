//go:build linux

package nativeapi

import (
	"context"
	"os"
	"time"
)

// GuestCounterOrigin binds a retained GuestCounterWorkload to the authenticated
// immutable instance metadata (project, instance name, volatile generation,
// creation time and start time) read through the exact retained domain client.
// It carries no GARM registration, exclusive job assignment, or publication
// authority; a trusted consumer must bind it to an original ledger registration
// and independently revalidate owner epoch custody through the sample window.
type GuestCounterOrigin struct {
	workload     GuestCounterWorkload
	instanceName string
	project      string
	generation   string
	createdAt    time.Time
	startedAt    time.Time
	observedAt   time.Time
}

// ObserveOrigin reads the authenticated running instance metadata through the
// exact retained client and guest incarnation, bracketed on both sides by local
// kernel custody and boundary checks. A same-name replacement (changed
// volatile.uuid), missing generation, incoherent timestamps, or stale/different
// client fails closed without fallback.
func (w GuestCounterWorkload) ObserveOrigin(ctx context.Context, c *Client, g GuestIncarnation) (GuestCounterOrigin, error) {
	if ctx == nil || ctx.Err() != nil || c == nil || !name(g.name) ||
		!w.CurrentFor(c, g) || c.CheckBoundary(ctx) != nil {
		return GuestCounterOrigin{}, ErrNative
	}
	raw, err := c.read(ctx, "/1.0/instances/"+g.name)
	if err != nil {
		return GuestCounterOrigin{}, ErrNative
	}
	observedAt := time.Now().UTC()
	generation, createdAt, startedAt, err := parseGuestOriginMetadata(raw, g.name, w.ResourceID(), observedAt)
	if err != nil {
		return GuestCounterOrigin{}, ErrNative
	}
	if !w.CurrentFor(c, g) || c.CheckBoundary(ctx) != nil || ctx.Err() != nil {
		return GuestCounterOrigin{}, ErrNative
	}
	return GuestCounterOrigin{
		workload:     w,
		instanceName: g.name,
		project:      "default",
		generation:   generation,
		createdAt:    createdAt,
		startedAt:    startedAt,
		observedAt:   observedAt,
	}, nil
}

func parseGuestOriginMetadata(raw []byte, expectedName, expectedUUID string, observedAt time.Time) (string, time.Time, time.Time, error) {
	if !name(expectedName) || !uuid(expectedUUID) || observedAt.IsZero() {
		return "", time.Time{}, time.Time{}, ErrNative
	}
	m, err := syncMetadata(raw)
	if err != nil {
		return "", time.Time{}, time.Time{}, ErrNative
	}
	for k, want := range map[string]string{"name": expectedName, "type": "container", "status": "Running"} {
		v, err := field[string](m, k)
		if err != nil || v != want {
			return "", time.Time{}, time.Time{}, ErrNative
		}
	}
	code, err := field[int](m, "status_code")
	if err != nil || code != 103 {
		return "", time.Time{}, time.Time{}, ErrNative
	}
	cfg, err := stringMap(m["config"])
	if err != nil {
		return "", time.Time{}, time.Time{}, ErrNative
	}
	if cfg["volatile.uuid"] != expectedUUID {
		return "", time.Time{}, time.Time{}, ErrNative
	}
	generation := cfg["volatile.uuid.generation"]
	if !uuid(generation) {
		return "", time.Time{}, time.Time{}, ErrNative
	}
	createdRaw, err := field[string](m, "created_at")
	if err != nil {
		return "", time.Time{}, time.Time{}, ErrNative
	}
	startedRaw, err := field[string](m, "last_used_at")
	if err != nil {
		return "", time.Time{}, time.Time{}, ErrNative
	}
	createdAt, err := time.Parse(time.RFC3339Nano, createdRaw)
	if err != nil || createdAt.IsZero() {
		return "", time.Time{}, time.Time{}, ErrNative
	}
	startedAt, err := time.Parse(time.RFC3339Nano, startedRaw)
	if err != nil || startedAt.IsZero() {
		return "", time.Time{}, time.Time{}, ErrNative
	}
	createdAt, startedAt, observedAt = createdAt.UTC(), startedAt.UTC(), observedAt.UTC()
	if createdAt.After(startedAt) || startedAt.After(observedAt) || createdAt.After(observedAt) {
		return "", time.Time{}, time.Time{}, ErrNative
	}
	return generation, createdAt, startedAt, nil
}

func (o GuestCounterOrigin) ResourceID() string                { return o.workload.ResourceID() }
func (o GuestCounterOrigin) DomainID() string                  { return o.workload.DaemonIdentity().DomainID() }
func (o GuestCounterOrigin) PolicyDigest() string              { return o.workload.PolicyDigest() }
func (o GuestCounterOrigin) PeerFingerprint() string           { return o.workload.DaemonIdentity().ServerKey() }
func (o GuestCounterOrigin) Member() string                    { return o.workload.DaemonIdentity().ServerName() }
func (o GuestCounterOrigin) Project() string                   { return o.project }
func (o GuestCounterOrigin) InstanceName() string              { return o.instanceName }
func (o GuestCounterOrigin) Generation() string                { return o.generation }
func (o GuestCounterOrigin) BootID() string                    { return o.workload.BootID() }
func (o GuestCounterOrigin) StartTicks() uint64                { return o.workload.StartTicks() }
func (o GuestCounterOrigin) InstanceCreatedAt() time.Time      { return o.createdAt }
func (o GuestCounterOrigin) InstanceStartedAt() time.Time      { return o.startedAt }
func (o GuestCounterOrigin) AllocationObservedAt() time.Time   { return o.observedAt }
func (o GuestCounterOrigin) CgroupIdentity() (dev, ino uint64) { return o.workload.CgroupIdentity() }
func (o GuestCounterOrigin) Current() bool                     { return o.workload.Current() }
func (o GuestCounterOrigin) CurrentFor(c *Client, g GuestIncarnation) bool {
	return o.workload.CurrentFor(c, g)
}
func (o GuestCounterOrigin) OpenWorkload(ctx context.Context) (int, *os.File, error) {
	return o.workload.OpenWorkload(ctx)
}
