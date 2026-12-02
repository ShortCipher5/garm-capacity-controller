//go:build linux

package jobcounters

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
)

// ErrProvisional reports unavailable raw observations, not failed job evidence.
var ErrProvisional = errors.New("provisional workload observations unavailable")

const (
	provisionalCadence = 30 * time.Second
	// At steady cadence this retains two hours plus both endpoints. A
	// delayed assignment cannot grow memory; eviction is explicit.
	provisionalCapacity = 241
)

// ProvisionalSnapshot is a copy of unlabeled process-local observations. Its
// timestamps bracket the reads, not GitHub job execution or exclusive custody.
// It is deliberately neither an ExactWindow nor an input to the publisher.
type ProvisionalSnapshot struct {
	Points    []Point // oldest first; absent counters are nil
	Truncated bool    // earlier readings have been evicted
}

type provisionalRing struct {
	points    []Point
	next      int // oldest slot after first wrap
	truncated bool
	lastCPU   uint64
	hasCPU    bool
}

func (r *provisionalRing) append(p Point) error {
	if p.Before.IsZero() || p.After.Before(p.Before) || p.After.Sub(p.Before) > cihealth.MaxJobResourceGap ||
		p.CgroupIno == 0 || (p.CPUNanos == nil && p.MemoryBytes == nil) ||
		p.Device != "" || p.DiskReadBytes != nil || p.DiskWriteBytes != nil {
		return fmt.Errorf("%w: invalid CPU/memory observation", ErrProvisional)
	}
	if n := len(r.points); n > 0 {
		idx := n - 1
		if r.truncated {
			idx = (r.next + n - 1) % n
		}
		prev := r.points[idx]
		if p.CgroupDev != prev.CgroupDev || p.CgroupIno != prev.CgroupIno ||
			p.Before.Before(prev.After) || !p.After.After(prev.After) || p.After.Sub(prev.Before) > cihealth.MaxJobResourceGap ||
			(p.CPUNanos != nil && r.hasCPU && *p.CPUNanos < r.lastCPU) {
			return fmt.Errorf("%w: changed identity, discontinuous time or reset counter", ErrProvisional)
		}
	}
	if p.CPUNanos != nil {
		r.lastCPU = *p.CPUNanos
		r.hasCPU = true
	}
	if len(r.points) < provisionalCapacity {
		r.points = append(r.points, p)
	} else {
		r.points[r.next] = p
		r.next = (r.next + 1) % len(r.points)
		r.truncated = true
	}
	return nil
}

func copyCounter(v *uint64) *uint64 {
	if v == nil {
		return nil
	}
	n := *v
	return &n
}

func (r *provisionalRing) snapshot() (ProvisionalSnapshot, error) {
	if len(r.points) < 2 {
		return ProvisionalSnapshot{}, fmt.Errorf("%w: fewer than two readings", ErrProvisional)
	}
	points := make([]Point, len(r.points))
	for i := range points {
		p := r.points[(r.next+i)%len(r.points)]
		p.CPUNanos, p.MemoryBytes = copyCounter(p.CPUNanos), copyCounter(p.MemoryBytes)
		points[i] = p
	}
	return ProvisionalSnapshot{Points: points, Truncated: r.truncated}, nil
}

// Provisional is bound to the original provider-observed workload capability.
// It does not establish an earlier lease, registration, assignment or exclusive
// job. It cannot reopen a workload by path, PID, name, or inode.
type Provisional struct {
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	identity nativecapsule.CounterIdentity
	current  func() bool
	read     func(context.Context) (Point, error)
	release  func() error
	ring     provisionalRing
	failure  error
}

// OpenProvisional takes the first reading before returning, then samples at a
// fixed cadence until Close, loss of custody, failure or the maximum job
// window. ctx must be the owner's guest-lifetime context, not the CREATE RPC.
func OpenProvisional(ctx context.Context, id nativecapsule.CounterIdentity) (*Provisional, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, fmt.Errorf("%w: inactive owner context", ErrProvisional)
	}
	_, fd, err := id.OpenWorkload()
	if err != nil {
		return nil, fmt.Errorf("%w: original workload is unavailable", ErrProvisional)
	}
	return startProvisional(ctx, id, id.Current, func(ctx context.Context) (Point, error) { return Capture(ctx, fd, "") }, fd.Close, provisionalCadence)
}

func startProvisional(ctx context.Context, id nativecapsule.CounterIdentity, current func() bool, read func(context.Context) (Point, error), release func() error, cadence time.Duration) (*Provisional, error) {
	life, cancel := context.WithTimeout(ctx, cihealth.MaxJobResourceWindow)
	p := &Provisional{ctx: life, cancel: cancel, done: make(chan struct{}), identity: id, current: current, read: read, release: release}
	if err := p.sample(); err != nil {
		p.stop()
		return nil, err
	}
	go func() {
		t := time.NewTicker(cadence)
		defer t.Stop()
		defer p.stop()
		for {
			select {
			case <-life.Done():
				return
			case <-t.C:
				if p.sample() != nil {
					return
				}
			}
		}
	}()
	return p, nil
}

func (p *Provisional) fail(err error) error {
	if p.failure == nil {
		p.failure = err
	}
	p.ring = provisionalRing{}
	p.cancel()
	return p.failure
}

func (p *Provisional) sample() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sampleLocked()
}

func (p *Provisional) sampleLocked() error {
	if p.ctx.Err() != nil || !p.current() {
		return p.fail(fmt.Errorf("%w: original workload is no longer current", ErrProvisional))
	}
	point, err := p.read(p.ctx)
	if err != nil || p.ctx.Err() != nil || !p.current() {
		return p.fail(fmt.Errorf("%w: read or custody check failed", ErrProvisional))
	}
	if err := p.ring.append(point); err != nil {
		return p.fail(err)
	}
	return nil
}

func (p *Provisional) stop() {
	p.cancel()
	p.mu.Lock()
	if p.failure == nil {
		p.failure = fmt.Errorf("%w: capture stopped", ErrProvisional)
	}
	p.ring = provisionalRing{}
	_ = p.release()
	p.mu.Unlock()
	close(p.done)
}

// Close stops sampling, drops retained points, and waits for descriptor
// release. Safe to call multiple times or concurrently.
func (p *Provisional) Close() {
	if p == nil || p.cancel == nil {
		return
	}
	p.cancel()
	<-p.done
}

// Snapshot accepts only the same process-local capability, never scalar
// identity parameters. Even a valid snapshot is not job-attributable: an
// independent positive witness of single-job exclusivity across the actual
// sample window is required. No production collector consumes this type.
func (p *Provisional) Snapshot(id nativecapsule.CounterIdentity) (ProvisionalSnapshot, error) {
	if p == nil || p.ctx == nil {
		return ProvisionalSnapshot{}, ErrProvisional
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snapshotLocked(id)
}

func (p *Provisional) snapshotLocked(id nativecapsule.CounterIdentity) (ProvisionalSnapshot, error) {
	if p.failure != nil {
		return ProvisionalSnapshot{}, p.failure
	}
	if id != p.identity {
		return ProvisionalSnapshot{}, fmt.Errorf("%w: wrong workload capability", ErrProvisional)
	}
	if p.ctx.Err() != nil || !p.current() {
		return ProvisionalSnapshot{}, p.fail(fmt.Errorf("%w: original workload is no longer current", ErrProvisional))
	}
	s, err := p.ring.snapshot()
	if err != nil {
		return ProvisionalSnapshot{}, err
	}
	now := time.Now().UTC()
	last := s.Points[len(s.Points)-1].After
	if now.Before(last) || now.Sub(last) > cihealth.MaxJobResourceGap || p.ctx.Err() != nil || !p.current() {
		return ProvisionalSnapshot{}, p.fail(fmt.Errorf("%w: stale readings or lost custody", ErrProvisional))
	}
	return s, nil
}

// Seal takes a final reading while the guest is still alive, returns the
// neutral sample series once, and closes the sampler. Call BEFORE removing
// the guest on an owner-controlled clean stop, not as a teardown fallback.
// An already-lost epoch yields no data. The caller still needs independent
// proof of job identity, coverage and exclusivity before attributing a point.
func (p *Provisional) Seal(id nativecapsule.CounterIdentity) (ProvisionalSnapshot, error) {
	if p == nil || p.ctx == nil {
		return ProvisionalSnapshot{}, ErrProvisional
	}
	p.mu.Lock()
	if id != p.identity {
		p.mu.Unlock()
		return ProvisionalSnapshot{}, fmt.Errorf("%w: wrong workload capability", ErrProvisional)
	}
	if p.failure != nil {
		err := p.failure
		p.mu.Unlock()
		return ProvisionalSnapshot{}, err
	}
	err := p.sampleLocked()
	var s ProvisionalSnapshot
	if err == nil {
		s, err = p.snapshotLocked(id)
	}
	p.fail(fmt.Errorf("%w: capture sealed", ErrProvisional))
	p.mu.Unlock()
	<-p.done
	return s, err
}
