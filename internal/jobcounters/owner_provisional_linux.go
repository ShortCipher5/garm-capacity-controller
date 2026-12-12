//go:build linux

package jobcounters

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// OwnerCounterWindow is a bounded, detached counter window extracted by the
// host-domain owner from its local provisional ring for one exact original
// workload. It carries no kernel descriptors, host paths, or GARM/GitHub
// authority; the controller must independently join it to the original ledger
// registration, sealed GitHub completion, and live GARM row before reducing.
type OwnerCounterWindow struct {
	Runtime              cihealth.StockRunnerIncarnation
	InstanceCreatedAt    time.Time
	AllocationObservedAt time.Time
	OpeningObservedAt    time.Time
	ClosingObservedAt    time.Time
	DiskDevice           string
	Points               []Point
}

// OwnerProvisional captures bounded pre-assignment and in-flight cgroup
// observations inside the host-domain owner process on one proven HeldWorkload.
// It holds the duplicated O_RDONLY workload cgroup descriptor only for the
// measurement lifetime and closes it immediately on Revoke, Close, or any
// physical/custody drift.
type OwnerProvisional struct {
	mu       sync.Mutex
	ctx      context.Context
	workload HeldWorkload

	resourceID string
	domainID   string
	policy     string
	runtime    cihealth.StockRunnerIncarnation
	createdAt  time.Time
	allocAt    time.Time
	initPID    int
	cgroup     *os.File
	dev, ino   uint64
	disk       DiskCustody
	key        provisionalKernelKey
	ring       provisionalPointRing

	revoked bool
	closed  bool
}

// OpenOwnerProvisional verifies the held kernel workload against the local
// host (boot ID, init start ticks, non-root cgroup v2 directory, and init
// membership) and retains the duplicated read-only cgroup descriptor for
// bounded provisional sampling.
func OpenOwnerProvisional(ctx context.Context, workload HeldWorkload) (*OwnerProvisional, error) {
	if workload == nil || !freshProbeActive(ctx, time.Now()) || !workload.Current() {
		return nil, fmt.Errorf("%w: owner provisional custody unavailable", ErrProducer)
	}
	if err := validateHeldWorkloadMetadata(workload); err != nil {
		return nil, err
	}
	runtime := workload.RuntimeIncarnation()
	runtime.StartedAt = runtime.StartedAt.UTC()
	createdAt := workload.InstanceCreatedAt().UTC()
	allocAt := workload.AllocationObservedAt().UTC()
	bootBytes, ok := parseBootUUIDBytes(runtime.BootID)
	if !ok {
		return nil, fmt.Errorf("%w: invalid owner workload boot id", ErrProducer)
	}
	wantDev, wantIno := workload.CgroupIdentity()
	if wantIno == 0 {
		return nil, fmt.Errorf("%w: owner workload cgroup identity missing", ErrProducer)
	}

	initPID, cgroup, err := workload.OpenWorkload(ctx)
	if err != nil || cgroup == nil || initPID <= 1 {
		if cgroup != nil {
			_ = cgroup.Close()
		}
		return nil, fmt.Errorf("%w: owner workload descriptor unavailable", ErrProducer)
	}
	keep := false
	defer func() {
		if !keep {
			_ = cgroup.Close()
		}
	}()

	boot, err := bootIDReader()
	if err != nil || boot == "" || boot != runtime.BootID {
		return nil, fmt.Errorf("%w: owner host boot ID mismatch", ErrProducer)
	}
	ticks, err := ticksReader(initPID)
	if err != nil || ticks == 0 || ticks != runtime.ProcessStartTicks {
		return nil, fmt.Errorf("%w: owner init process start ticks mismatch", ErrProducer)
	}
	dev, ino, err := cgroupConfirmer(cgroup, initPID)
	if err != nil || dev != wantDev || ino != wantIno {
		return nil, fmt.Errorf("%w: owner cgroup confirmation mismatch", ErrProducer)
	}
	if !workload.Current() || !freshProbeActive(ctx, time.Now()) {
		return nil, fmt.Errorf("%w: owner workload custody lost during open", ErrProducer)
	}

	disk := workloadDiskCustody(workload)
	keep = true
	return &OwnerProvisional{
		ctx:        ctx,
		workload:   workload,
		resourceID: workload.ResourceID(),
		domainID:   workload.DomainID(),
		policy:     workload.PolicyDigest(),
		runtime:    runtime,
		createdAt:  createdAt,
		allocAt:    allocAt,
		initPID:    initPID,
		cgroup:     cgroup,
		dev:        dev,
		ino:        ino,
		disk:       disk,
		ring:       provisionalPointRing{capacity: cihealth.NativeOwnerCounterRingCapacity},
		key: provisionalKernelKey{
			bootID:     bootBytes,
			initPID:    initPID,
			startTicks: runtime.ProcessStartTicks,
			cgroupDev:  dev,
			cgroupIno:  ino,
			device:     disk.Device,
		},
	}, nil
}

// Sample captures one bounded cgroup observation into the owner provisional
// ring, revalidating local physical and owner custody before and after the
// read. Any drift, reset, or gap permanently revokes custody and closes the
// held descriptor.
func (o *OwnerProvisional) Sample(ctx context.Context) error {
	if o == nil {
		return fmt.Errorf("%w: owner provisional session missing", ErrProducer)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.physicalCurrentLocked(ctx) {
		o.revokeAndCloseLocked()
		return fmt.Errorf("%w: owner provisional custody revoked before read", ErrProducer)
	}
	localBefore := time.Now()
	pt, err := captureDisk(ctx, o.cgroup, o.disk)
	localAfter := time.Now()
	if err != nil || !freshProbeActive(ctx, localAfter) || !o.physicalCurrentLocked(ctx) {
		o.revokeAndCloseLocked()
		return fmt.Errorf("%w: owner provisional capture failed", ErrProducer)
	}
	if err := o.ring.append(o.key, provisionalRingPoint{
		point:       pt,
		localBefore: localBefore,
		localAfter:  localAfter,
	}); err != nil {
		o.revokeAndCloseLocked()
		return fmt.Errorf("%w: owner provisional observation rejected", ErrProducer)
	}
	return nil
}

// Run captures bounded observations at interval (<= MaxJobResourceGap) until
// cancellation, revocation, or close.
func (o *OwnerProvisional) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 || interval > cihealth.MaxJobResourceGap {
		return fmt.Errorf("%w: invalid owner provisional cadence", ErrProducer)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := o.Sample(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// SnapshotWindow revalidates live physical and owner custody, verifies that
// [startedAt, endedAt] is bracketed by an independently captured pre-start
// opening point and a live closing check within MaxJobResourceGap, and returns
// only strictly in-window points (never straddling or post-end points).
func (o *OwnerProvisional) SnapshotWindow(ctx context.Context, startedAt, endedAt time.Time) (OwnerCounterWindow, error) {
	if o == nil {
		return OwnerCounterWindow{}, fmt.Errorf("%w: owner provisional session missing", ErrProducer)
	}
	start, end := startedAt.UTC(), endedAt.UTC()
	if start.IsZero() || !end.After(start) || end.Sub(start) > cihealth.MaxJobResourceWindow {
		return OwnerCounterWindow{}, fmt.Errorf("%w: invalid job window", ErrProducer)
	}

	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.physicalCurrentLocked(ctx) {
		o.revokeAndCloseLocked()
		return OwnerCounterWindow{}, fmt.Errorf("%w: owner workload custody not current", ErrProducer)
	}
	now := time.Now().UTC()
	if now.Before(end) || now.Sub(end) > cihealth.MaxJobResourceGap {
		return OwnerCounterWindow{}, fmt.Errorf("%w: closing observation outside completion cadence", ErrProducer)
	}
	snap, err := o.ring.snapshotForPromotion(o.key)
	if err != nil {
		return OwnerCounterWindow{}, fmt.Errorf("%w: no provisional opening observation available", ErrProducer)
	}
	openPt, inWindow, err := selectProvisionalBracketBounded(snap, start, end, cihealth.NativeOwnerCounterPointLimit)
	if err != nil {
		return OwnerCounterWindow{}, err
	}
	var prevCPU, prevRead, prevWrite uint64
	hasCPU, hasRead, hasWrite := false, false, false
	if openPt.point.CPUNanos != nil {
		prevCPU, hasCPU = *openPt.point.CPUNanos, true
	}
	if openPt.point.DiskReadBytes != nil {
		prevRead, hasRead = *openPt.point.DiskReadBytes, true
	}
	if openPt.point.DiskWriteBytes != nil {
		prevWrite, hasWrite = *openPt.point.DiskWriteBytes, true
	}
	for _, pt := range inWindow {
		if pt.CPUNanos != nil {
			if hasCPU && *pt.CPUNanos < prevCPU {
				o.revokeAndCloseLocked()
				return OwnerCounterWindow{}, fmt.Errorf("%w: counter discontinuity detected", ErrProducer)
			}
			prevCPU, hasCPU = *pt.CPUNanos, true
		}
		if pt.DiskReadBytes != nil {
			if hasRead && *pt.DiskReadBytes < prevRead {
				o.revokeAndCloseLocked()
				return OwnerCounterWindow{}, fmt.Errorf("%w: disk read counter discontinuity detected", ErrProducer)
			}
			prevRead, hasRead = *pt.DiskReadBytes, true
		}
		if pt.DiskWriteBytes != nil {
			if hasWrite && *pt.DiskWriteBytes < prevWrite {
				o.revokeAndCloseLocked()
				return OwnerCounterWindow{}, fmt.Errorf("%w: disk write counter discontinuity detected", ErrProducer)
			}
			prevWrite, hasWrite = *pt.DiskWriteBytes, true
		}
	}
	if !o.physicalCurrentLocked(ctx) {
		o.revokeAndCloseLocked()
		return OwnerCounterWindow{}, fmt.Errorf("%w: owner workload custody lost during window snapshot", ErrProducer)
	}
	return OwnerCounterWindow{
		Runtime:              o.runtime,
		InstanceCreatedAt:    o.createdAt,
		AllocationObservedAt: o.allocAt,
		OpeningObservedAt:    openPt.point.After.UTC(),
		ClosingObservedAt:    now,
		DiskDevice:           o.disk.Device,
		Points:               inWindow,
	}, nil
}

// Current reports whether local physical and owner custody remain live.
func (o *OwnerProvisional) Current() bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.physicalCurrentLocked(o.ctx) {
		o.revokeAndCloseLocked()
		return false
	}
	return true
}

// Revoke permanently latches this owner sampler closed and closes its held
// duplicated workload cgroup descriptor.
func (o *OwnerProvisional) Revoke() {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.revokeAndCloseLocked()
	o.mu.Unlock()
}

// Close permanently revokes this owner sampler and closes its held descriptor.
func (o *OwnerProvisional) Close() error {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	file := o.closeHandleLocked()
	o.mu.Unlock()
	if file != nil {
		return file.Close()
	}
	return nil
}

func (o *OwnerProvisional) physicalCurrentLocked(ctx context.Context) bool {
	if o.revoked || o.closed || o.cgroup == nil || o.workload == nil {
		return false
	}
	if !freshProbeActive(o.ctx, time.Now()) || !freshProbeActive(ctx, time.Now()) || !o.workload.Current() {
		return false
	}
	if boot, err := bootIDReader(); err != nil || boot != o.runtime.BootID {
		return false
	}
	if ticks, err := ticksReader(o.initPID); err != nil || ticks != o.runtime.ProcessStartTicks {
		return false
	}
	return cgroupAliveChecker(o.cgroup, o.dev, o.ino)
}

func (o *OwnerProvisional) revokeAndCloseLocked() {
	file := o.closeHandleLocked()
	if file != nil {
		_ = file.Close()
	}
}

func (o *OwnerProvisional) closeHandleLocked() *os.File {
	o.revoked = true
	o.closed = true
	_ = o.ring.refuse()
	file := o.cgroup
	o.cgroup = nil
	return file
}
