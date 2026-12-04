//go:build linux

package nativeapi

import (
	"context"
	"time"
)

// CgroupBoundRetirementEvidence joins two removal observations of the same
// held guest cgroup with legacy retirement observations. It is not authority,
// a statement about tasks delegated outside the original guest, or a record
// that can be recreated after owner loss.
type CgroupBoundRetirementEvidence struct {
	began       time.Time
	first, last GuestCgroupRemovalObservation
	retirement  RetirementEvidence
}

func (o CgroupBoundRetirementEvidence) Fresh() bool {
	age := time.Since(o.began)
	if o.began.IsZero() || age < 0 || age >= 5*time.Second || !o.retirement.Fresh() {
		return false
	}
	namespace := o.retirement.Namespace()
	return namespace.Terminated() && cgroupRemovalMatches(o.first, namespace) &&
		cgroupRemovalMatches(o.last, namespace) &&
		o.first.CgroupInode() != 0 && o.first.CgroupInode() == o.last.CgroupInode() &&
		!o.first.ObservedAt().After(o.retirement.ObservedAt()) &&
		!o.last.ObservedAt().Before(namespace.ObservedAt())
}

func (o CgroupBoundRetirementEvidence) CgroupInode() uint64 {
	if !o.Fresh() {
		return 0
	}
	return o.last.CgroupInode()
}

func (o CgroupBoundRetirementEvidence) CgroupObservedAt() time.Time {
	if !o.Fresh() {
		return time.Time{}
	}
	return o.last.ObservedAt()
}

func cgroupRemovalMatches(cgroup GuestCgroupRemovalObservation, namespace PIDNamespaceTerminationObservation) bool {
	return cgroup.Removed() && cgroup.ResourceID() == namespace.ResourceID() &&
		cgroup.DomainID() == namespace.DomainID() && cgroup.PolicyDigest() == namespace.PolicyDigest() &&
		cgroup.Name() == namespace.Name()
}

// Retirement is a freshness-gated view of the joined diagnostic, not a
// standalone indication of an available slot.
func (o CgroupBoundRetirementEvidence) Retirement() RetirementEvidence {
	if !o.Fresh() {
		return RetirementEvidence{}
	}
	return o.retirement
}

func effectiveCgroupRetirementCutoff(parent context.Context, began time.Time) time.Time {
	window := 5 * time.Second
	if deadline, ok := parent.Deadline(); ok && deadline.Sub(began) < window {
		window = deadline.Sub(began)
	}
	// Retain began's monotonic reading, even when the earlier parent
	// deadline was supplied as wall time only.
	return began.Add(window)
}

func activeCgroupRetirementRead(ctx context.Context, now, cutoff time.Time) bool {
	deadline, ok := ctx.Deadline()
	return ok && ctx.Err() == nil && now.Before(deadline) && now.Before(cutoff)
}

// ObserveCgroupBoundRetirementEvidence is an opt-in diagnostic read, after
// terminal DELETE only. Both cgroup reads use the same retained GuestIncarnation
// (not a pathname, replacement guest, or rebuilt handle). The existing
// qualified-native checks for terminal DELETE, namespace exit, and ZFS
// accounting run between those reads. There are no writes or retries.
func (c *Client) ObserveCgroupBoundRetirementEvidence(parent context.Context, p Prepared, deleted RetirementOperation, guest GuestIncarnation, tracker StorageReclamationTracker) (CgroupBoundRetirementEvidence, error) {
	zero := CgroupBoundRetirementEvidence{}
	if parent == nil || parent.Err() != nil || c == nil || c.capsule == nil || !c.matches(p) ||
		!deleted.Valid() || deleted.Step() != "delete" || deleted.Outcome() != "succeeded" ||
		guest.client != c || tracker.client != c || guest.resource != deleted.ResourceID() ||
		tracker.resource != deleted.ResourceID() || guest.name != p.name || tracker.name != p.name ||
		guest.policy != c.PolicyDigest() || tracker.policy != c.PolicyDigest() || tracker.domain != c.policy.DomainID() {
		return zero, ErrNative
	}
	began := time.Now()
	cutoff := effectiveCgroupRetirementCutoff(parent, began)
	ctx, cancel := context.WithDeadline(parent, cutoff)
	defer cancel()
	alive := func() bool { return activeCgroupRetirementRead(ctx, time.Now(), cutoff) }
	if !alive() {
		return zero, ErrNative
	}
	first, err := c.ObserveGuestCgroupRemoval(ctx, p, guest)
	if err != nil || !first.Removed() || !alive() {
		return zero, ErrNative
	}
	retirement, err := c.ObserveRetirementEvidence(ctx, p, deleted, guest, tracker)
	if err != nil || !retirement.Fresh() || !alive() {
		return zero, ErrNative
	}
	last, err := c.ObserveGuestCgroupRemoval(ctx, p, guest)
	if err != nil || !last.Removed() || c.CheckBoundary(ctx) != nil || !alive() {
		return zero, ErrNative
	}
	out := CgroupBoundRetirementEvidence{began: began, first: first, last: last, retirement: retirement}
	if !out.Fresh() || !alive() {
		return zero, ErrNative
	}
	return out, nil
}
