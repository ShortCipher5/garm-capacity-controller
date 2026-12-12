//go:build linux

package jobcounters

import (
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// Adapted from the bounded observation ring in draft #503. This private ring
// owns no process, descriptor, context, reader, job identity or proof. It
// cannot turn a kernel key or any pre-assignment point into usage authority.
var errProvisionalRing = errors.New("provisional counter series unavailable")

// Legacy short-window producer; the native owner passes its own longer cap.
const provisionalRingCapacity = 241

// A future trusted owner supplies this exact held kernel identity and
// revalidates its own custody outside the ring. Matching values alone are not
// evidence the source still owns a process, cgroup or allocation.
type provisionalKernelKey struct {
	bootID               [16]byte
	initPID              int
	startTicks           uint64
	cgroupDev, cgroupIno uint64
	device               string
}

type provisionalRingPoint struct {
	point Point
	// Local process monotonic bracket around Capture; Point's own UTC wall
	// times cannot prove elapsed time or be substituted for this bracket.
	localBefore, localAfter time.Time
}

type provisionalRingSnapshot struct {
	points    []provisionalRingPoint // oldest first, detached; not job timestamps
	truncated bool                   // an earlier reading was evicted; it must not be reconstructed
}

type provisionalPointRing struct {
	capacity           int
	key                provisionalKernelKey
	points             []provisionalRingPoint
	next               int
	truncated, refused bool
	lastCPU            uint64
	hasCPU             bool
	lastDiskRead       uint64
	hasDiskRead        bool
	lastDiskWrite      uint64
	hasDiskWrite       bool
}

func (r *provisionalPointRing) refuse() error {
	*r = provisionalPointRing{refused: true, capacity: r.capacity}
	return errProvisionalRing
}

func monotonicProvisionalTime(t time.Time) bool {
	// Round(0) strips the monotonic reading; equality here intentionally
	// checks whether the caller actually retained it.
	return !t.IsZero() && t != t.Round(0)
}

func cloneProvisionalPoint(p provisionalRingPoint) provisionalRingPoint {
	p.point = clonePoint(p.point)
	return p
}

func (r *provisionalPointRing) append(key provisionalKernelKey, p provisionalRingPoint) error {
	if r == nil || r.refused {
		return errProvisionalRing
	}
	o := p.point
	if key.bootID == ([16]byte{}) || key.initPID <= 0 || key.startTicks == 0 || key.cgroupIno == 0 ||
		o.CgroupDev != key.cgroupDev || o.CgroupIno != key.cgroupIno ||
		o.Before.IsZero() || o.After.Before(o.Before) || o.After.Sub(o.Before) > cihealth.MaxJobResourceGap ||
		(o.CPUNanos == nil && o.MemoryBytes == nil && o.DiskReadBytes == nil && o.DiskWriteBytes == nil && o.DiskUsedBytes == nil) ||
		o.Device != key.device ||
		key.device == "" && (o.DiskReadBytes != nil || o.DiskWriteBytes != nil || o.DiskUsedBytes != nil) ||
		key.device != "" && o.DiskUsedBytes == nil ||
		!monotonicProvisionalTime(p.localBefore) || !monotonicProvisionalTime(p.localAfter) ||
		p.localAfter.Before(p.localBefore) || p.localAfter.Sub(p.localBefore) > cihealth.MaxJobResourceGap {
		return r.refuse()
	}
	limit := r.capacity
	if limit == 0 {
		limit = provisionalRingCapacity
	}
	n := len(r.points)
	if n > 0 {
		prev := r.points[(r.next+n-1)%n]
		if r.key != key || p.localBefore.Before(prev.localAfter) || !p.localAfter.After(prev.localAfter) ||
			p.localAfter.Sub(prev.localBefore) > cihealth.MaxJobResourceGap ||
			o.Before.Before(prev.point.After) || !o.After.After(prev.point.After) ||
			(o.CPUNanos != nil && r.hasCPU && *o.CPUNanos < r.lastCPU) ||
			(o.DiskReadBytes != nil && r.hasDiskRead && *o.DiskReadBytes < r.lastDiskRead) ||
			(o.DiskWriteBytes != nil && r.hasDiskWrite && *o.DiskWriteBytes < r.lastDiskWrite) {
			return r.refuse()
		}
	} else {
		r.key = key
	}
	if o.CPUNanos != nil {
		r.lastCPU, r.hasCPU = *o.CPUNanos, true
	}
	if o.DiskReadBytes != nil {
		r.lastDiskRead, r.hasDiskRead = *o.DiskReadBytes, true
	}
	if o.DiskWriteBytes != nil {
		r.lastDiskWrite, r.hasDiskWrite = *o.DiskWriteBytes, true
	}
	p = cloneProvisionalPoint(p)
	if n < limit {
		// Allocate only as needed without increasing the backing capacity
		// beyond the declared maximum on the last growth.
		if n == cap(r.points) && n*2 >= limit {
			bounded := make([]provisionalRingPoint, n, limit)
			copy(bounded, r.points)
			r.points = bounded
		}
		r.points = append(r.points, p)
	} else {
		r.points[r.next] = p
		r.next = (r.next + 1) % n
		r.truncated = true
	}
	return nil
}

func (r *provisionalPointRing) snapshot(key provisionalKernelKey) (provisionalRingSnapshot, error) {
	if r == nil || r.refused || len(r.points) < 2 || r.key != key {
		return provisionalRingSnapshot{}, errProvisionalRing
	}
	return r.snapshotLocked(), nil
}

// snapshotForPromotion returns a detached copy when at least one pre-start
// opening observation has been captured for key.
func (r *provisionalPointRing) snapshotForPromotion(key provisionalKernelKey) (provisionalRingSnapshot, error) {
	if r == nil || r.refused || len(r.points) < 1 || r.key != key {
		return provisionalRingSnapshot{}, errProvisionalRing
	}
	return r.snapshotLocked(), nil
}

func (r *provisionalPointRing) snapshotLocked() provisionalRingSnapshot {
	out := make([]provisionalRingPoint, len(r.points))
	for i := range out {
		out[i] = cloneProvisionalPoint(r.points[(r.next+i)%len(r.points)])
	}
	return provisionalRingSnapshot{points: out, truncated: r.truncated}
}
