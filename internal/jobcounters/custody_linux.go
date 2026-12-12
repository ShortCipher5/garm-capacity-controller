package jobcounters

import (
	"context"
	"os"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// lease is package-private and has no production issuer. It is the minimum
// positive grant a reviewed native provider must be able to maintain. A row,
// known cgroup path or GitHub completion receipt alone cannot create it.
type lease struct {
	job                  cihealth.JobKey
	runnerID             int64
	origin, scope, epoch string

	device string
	// device belongs to independently qualified storage topology; "" omits IO.
	dev, ino  uint64
	notBefore time.Time
	expires   time.Time
}

type attestation struct {
	lease lease
	// The provider positively observed exclusive assignment from notBefore
	// through this instant. Silence or the absence of other jobs is not proof.
	through time.Time
}

type execution struct {
	job        cihealth.JobKey
	runnerID   int64
	start, end time.Time
	expires    time.Time
}

const maxPoints = 120

// captureSession may run only on the local provider, with externally serialized
// owner operations. current and exact release opaque, revocable source
// observations without I/O; no configured identity can substitute for either.
type captureSession struct {
	initial lease
	current func() (attestation, bool)

	revoked bool
	last    time.Time
	points  []Point
}

func (s *captureSession) append(ctx context.Context, group *os.File) error {
	return s.record(ctx, func(d string) (Point, error) { return Capture(ctx, group, d) })
}

func (s *captureSession) proof(now time.Time) (attestation, bool) {
	var none attestation
	if s == nil || s.current == nil || s.revoked {
		return none, false
	}
	g := s.initial
	k := g.job.Attempt
	if k.Source == "" || k.RepositoryID <= 0 || k.WorkflowID <= 0 || k.RunID <= 0 || k.Attempt <= 0 ||
		g.job.JobID <= 0 || g.runnerID <= 0 || g.origin == "" || g.scope == "" || g.epoch == "" ||
		g.dev == 0 || g.ino == 0 || g.notBefore.IsZero() ||
		!g.expires.After(g.notBefore) || g.expires.Sub(g.notBefore) > cihealth.MaxJobResourceWindow ||
		now.Before(g.notBefore) || !now.Before(g.expires) {
		return none, false
	}
	got, ok := s.current()
	if !ok || got.lease != g || got.through.Before(g.notBefore) || got.through.After(now) {
		s.revoked = true
		return none, false
	}
	return got, true
}

func (s *captureSession) record(ctx context.Context, read func(string) (Point, error)) error {
	if ctx == nil || ctx.Err() != nil || read == nil {
		return ErrUnverified
	}
	start := time.Now()
	before, ok := s.proof(start)
	if !ok || len(s.points) >= maxPoints {
		return ErrUnverified
	}
	p, err := read(before.lease.device)
	end := time.Now()
	after, ok := s.proof(end)
	if err != nil || !ok || ctx.Err() != nil || after.through.Before(before.through) ||
		p.Before.Before(start) || p.After.After(end) || p.After.Before(p.Before) ||
		p.After.Sub(p.Before) > cihealth.MaxJobResourceGap || p.After.After(after.through) ||
		!s.last.IsZero() && !p.Before.After(s.last) ||
		p.CgroupDev != before.lease.dev || p.CgroupIno != before.lease.ino || p.Device != before.lease.device ||
		p.Device == "" && (p.DiskReadBytes != nil || p.DiskWriteBytes != nil || p.DiskUsedBytes != nil) ||
		p.Device != "" && p.DiskUsedBytes == nil {
		return ErrUnverified
	}
	s.last = p.After
	s.points = append(s.points, clonePoint(p))
	return nil
}

// deliver allows only points wholly inside the exact completed job window.
// It rechecks both independent sources before calling a local consumer; that
// consumer must use current as its final storage guard, including immediately
// before visibility (as in CompletedUsageWindow.Attach). Samples remain
// advisory and cannot be used for runner, provider or capacity operations.
func (s *captureSession) deliver(ctx context.Context, exact func() (execution, bool),
	attach func([]Point, func() bool) error) error {
	if ctx == nil || ctx.Err() != nil || exact == nil || attach == nil {
		return ErrUnverified
	}
	x, exactOK := exact()
	current := func() bool {
		now := time.Now()
		a, ok := s.proof(now)
		if !ok || !exactOK || ctx.Err() != nil || x.start.IsZero() || !x.end.After(x.start) ||
			x.start.Before(a.lease.notBefore) || x.end.After(a.through) || !now.Before(x.expires) ||
			x.job != a.lease.job || x.runnerID != a.lease.runnerID {
			return false
		}
		got, ok := exact()
		return ok && got == x
	}
	if !current() {
		return ErrUnverified
	}
	selected := make([]Point, 0, len(s.points))
	for _, p := range s.points {
		if !p.Before.Before(x.start) && !p.After.After(x.end) {
			selected = append(selected, clonePoint(p))
		}
	}
	if len(selected) == 0 || !current() {
		return ErrUnverified
	}
	if err := attach(selected, current); err != nil {
		return ErrUnverified
	}
	return nil
}

func clonePoint(p Point) Point {
	copyNumber := func(v *uint64) *uint64 {
		if v == nil {
			return nil
		}
		n := *v
		return &n
	}
	p.CPUNanos = copyNumber(p.CPUNanos)
	p.MemoryBytes = copyNumber(p.MemoryBytes)
	p.DiskReadBytes = copyNumber(p.DiskReadBytes)
	p.DiskWriteBytes = copyNumber(p.DiskWriteBytes)
	p.DiskUsedBytes = copyNumber(p.DiskUsedBytes)
	return p
}
