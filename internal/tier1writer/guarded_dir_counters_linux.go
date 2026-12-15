//go:build linux

package tier1writer

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
)

var guardedDirUsageProbe = remotedisktelemetry.ProbeGuardedDirUsage

const dirOwnerCountersPath = "/v1/native/dir/allocation-counters"

// This endpoint reads the original payload cgroup, including the runner's
// own overhead. It neither reads guest-controlled files nor performs a write.
type dirCounterReader interface {
	AllocationCounters(context.Context, nativeidentity.DirIncarnation) (cihealth.AllocationCounterPoint, error)
}

func (c *guardedDirOwnerClient) AllocationCounters(ctx context.Context, original nativeidentity.DirIncarnation) (cihealth.AllocationCounterPoint, error) {
	var p cihealth.AllocationCounterPoint
	err := c.call(ctx, dirOwnerCountersPath, original, &p)
	return p, err
}

func (o *GuardedDirNativeOwner) AllocationCounters(ctx context.Context, original nativeidentity.DirIncarnation) (cihealth.AllocationCounterPoint, error) {
	var none cihealth.AllocationCounterPoint
	if !o.mu.TryLock() {
		return none, ErrUnavailable
	}
	defer o.mu.Unlock()
	if !original.Valid() || original != o.guest.Original() || !o.config.Allocation.Staged() ||
		o.config.Keeper.VerifyRetainedCurrent(ctx, o.config.Head) != nil {
		return none, ErrUnavailable
	}
	usage, err := guardedDirUsageProbe(ctx, o.config.Allocation, o.config.Paths)
	if err != nil || usage.AllocationSHA256 != o.config.Allocation.Digest() {
		return none, ErrUnavailable
	}
	group, err := o.config.Native.OpenCounterGroup(ctx, o.prepared, o.guest)
	if err != nil {
		return none, err
	}
	defer group.Close()
	point, err := jobcounters.Capture(ctx, group, usage.Device)
	if err != nil || point.CgroupIno != original.CgroupInode || point.Device != usage.Device {
		return none, ErrUnavailable
	}
	var risk jobcounters.RiskCounters
	if o.prepared.GuestCPUQuota() > 0 {
		risk, err = jobcounters.ReadGuestRisk(ctx, group, original.CgroupInode)
	} else {
		risk, err = jobcounters.ReadRisk(ctx, group)
	}
	if err != nil || o.config.Native.VerifyGuardedDirRunning(ctx, o.prepared, o.guest) != nil {
		return none, ErrUnavailable
	}
	out := cihealth.AllocationCounterPoint{Before: point.Before, After: point.After, Device: point.CgroupDev, Inode: point.CgroupIno}
	if point.CPUNanos != nil {
		out.CPUTimeNanos = cihealth.ResourceValue{Known: true, Value: *point.CPUNanos}
	}
	if point.MemoryBytes != nil {
		out.MemoryBytes = cihealth.ResourceValue{Known: true, Value: *point.MemoryBytes}
	}
	if point.DiskReadBytes != nil {
		out.DiskReadBytes = cihealth.ResourceValue{Known: true, Value: *point.DiskReadBytes}
	}
	if point.DiskWriteBytes != nil {
		out.DiskWriteBytes = cihealth.ResourceValue{Known: true, Value: *point.DiskWriteBytes}
	}
	out.DiskUsedBytes = cihealth.ResourceValue{Known: true, Value: usage.UsedBytes}
	if usage.TotalBytes >= usage.UsedBytes {
		out.DiskAvailableBytes = cihealth.ResourceValue{Known: true, Value: usage.TotalBytes - usage.UsedBytes}
	}
	if risk.ThrottledNanos != nil {
		out.ThrottledNanos = cihealth.ResourceValue{Known: true, Value: *risk.ThrottledNanos}
	}
	if risk.OOMKills != nil {
		out.OOMKills = cihealth.ResourceValue{Known: true, Value: *risk.OOMKills}
	}
	return out, nil
}

// SampleGuardedDirCounters revalidates the recorded assignment, authenticated
// owner epoch and reply under an independent deadline. Failure has no effect
// on admission, job collection or retirement.
func (s *Server) SampleGuardedDirCounters(ctx context.Context, route admission.GuardedDirRoute, generation uint64) error {
	target, err := s.store.DirCounterTarget(ctx, route, generation)
	if err != nil {
		return err
	}
	lane, owner, epoch, err := s.originalDirOwner(ctx, target.Original)
	reader, ok := owner.(dirCounterReader)
	if err != nil || !ok || route != lane.Route {
		return ErrUnavailable
	}
	start := time.Now()
	point, err := reader.AllocationCounters(ctx, target.Original)
	end := time.Now()
	if err != nil || !route.MatchesOwnerEpoch(epoch) || end.Before(start) || end.UTC().Before(start.UTC()) || end.Sub(start) > cihealth.MaxJobResourceGap ||
		point.Before.IsZero() || point.After.Before(point.Before) || point.After.Sub(point.Before) > cihealth.MaxJobResourceGap {
		return ErrUnavailable
	}
	// Both authenticated owner reads happened within this writer-side request.
	// Independent host clock skew cannot place a sample inside a job boundary.
	point.Before, point.After = start.UTC(), end.UTC()
	return s.store.RecordDirCounter(ctx, route, generation, target, point)
}
