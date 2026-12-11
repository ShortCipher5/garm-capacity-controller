//go:build linux

package jobcounters

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

// ProvisionalSession captures bounded pre-assignment observations into the
// provisional point ring on one proven OriginalCustody handle before GitHub
// numeric job identity arrives.
//
// It never publishes or attributes measurements directly. Only Promote, given a
// sealed demandrepair.ActiveRunnerAssignment matching the same original
// registration, can transfer the independently captured pre-start opening
// bracket and any non-straddling in-window samples into a bounded Producer.
//
// Sampling runs strictly off the runner's critical path: a capture or custody
// failure revokes only this advisory telemetry session and its counter
// registration, never runner lifecycle authority.
type ProvisionalSession struct {
	mu       sync.Mutex
	custody  *OriginalCustody
	key      provisionalKernelKey
	disk     DiskCustody
	ring     provisionalPointRing
	promoted bool
	revoked  bool
	closed   bool
}

// OpenProvisional starts a pre-assignment provisional capture session bound to
// an already-proven OriginalCustody handle.
func OpenProvisional(ctx context.Context, custody *OriginalCustody) (*ProvisionalSession, error) {
	if custody == nil || !freshProbeActive(ctx, time.Now()) || !custody.Current() {
		return nil, fmt.Errorf("%w: provisional session custody unavailable", ErrProducer)
	}
	custody.mu.Lock()
	if !custody.currentLocked() {
		custody.mu.Unlock()
		return nil, fmt.Errorf("%w: provisional session custody lost", ErrProducer)
	}
	key := custody.kernelKeyLocked()
	disk := custody.disk
	bootID := custody.runtime.BootID
	initPID := custody.initPID
	startTick := custody.runtime.ProcessStartTicks
	custody.mu.Unlock()

	if boot, err := bootIDReader(); err != nil || boot != bootID {
		custody.Revoke()
		return nil, fmt.Errorf("%w: provisional host boot ID mismatch", ErrProducer)
	}
	if ticks, err := ticksReader(initPID); err != nil || ticks != startTick {
		custody.Revoke()
		return nil, fmt.Errorf("%w: provisional process epoch mismatch", ErrProducer)
	}
	if !custody.Current() || !freshProbeActive(ctx, time.Now()) {
		return nil, fmt.Errorf("%w: provisional session custody lost", ErrProducer)
	}
	return &ProvisionalSession{custody: custody, key: key, disk: disk}, nil
}

// Sample captures one bounded pre-assignment cgroup observation into the
// provisional ring. Provenance, epoch, and held descriptor custody are
// revalidated immediately before and after the read; any drift, reset, or gap
// permanently refuses the session and revokes the bound custody handle.
func (s *ProvisionalSession) Sample(ctx context.Context) error {
	if s == nil {
		return fmt.Errorf("%w: provisional session missing", ErrProducer)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.promoted {
		return fmt.Errorf("%w: provisional session already promoted", ErrProducer)
	}
	if s.revoked || s.closed || s.custody == nil || !freshProbeActive(ctx, time.Now()) {
		return fmt.Errorf("%w: provisional session unavailable", ErrProducer)
	}
	cgroup, bootID, initPID, startTick, ok := s.checkPhysicalCustody()
	if !ok {
		s.failLocked()
		return fmt.Errorf("%w: provisional custody revoked before read", ErrProducer)
	}

	localBefore := time.Now()
	pt, err := captureDisk(ctx, cgroup, s.disk)
	localAfter := time.Now()

	if err != nil || !freshProbeActive(ctx, localAfter) {
		s.failLocked()
		return fmt.Errorf("%w: provisional capture failed", ErrProducer)
	}
	if _, afterBoot, afterPID, afterTicks, ok := s.checkPhysicalCustody(); !ok ||
		afterBoot != bootID || afterPID != initPID || afterTicks != startTick {
		s.failLocked()
		return fmt.Errorf("%w: provisional custody revoked after read", ErrProducer)
	}
	if err := s.ring.append(s.key, provisionalRingPoint{
		point:       pt,
		localBefore: localBefore,
		localAfter:  localAfter,
	}); err != nil {
		s.failLocked()
		return fmt.Errorf("%w: provisional observation rejected", ErrProducer)
	}
	return nil
}

// Run captures bounded pre-assignment samples at interval (<= MaxJobResourceGap)
// until context cancellation, promotion, or custody loss.
func (s *ProvisionalSession) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 || interval > cihealth.MaxJobResourceGap {
		return fmt.Errorf("%w: invalid provisional sample cadence", ErrProducer)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := s.Sample(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Promote joins this provisional capture session to one exact enrolled GitHub
// job using the existing sealed assignment path (NativeCounterRegistration.BindActive).
// It requires a genuinely captured pre-start opening observation within
// MaxJobResourceGap of the job start, carries forward any non-straddling
// in-window points up to maxPoints, and never backdates or synthesizes totals.
func (s *ProvisionalSession) Promote(ctx context.Context, assignment demandrepair.ActiveRunnerAssignment) (*Producer, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: provisional session missing", ErrProducer)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.promoted || s.revoked || s.closed || s.custody == nil || !freshProbeActive(ctx, time.Now()) {
		return nil, fmt.Errorf("%w: provisional session unavailable for promotion", ErrProducer)
	}
	if !s.custody.Current() {
		s.failLocked()
		return nil, fmt.Errorf("%w: custody lost before promotion", ErrProducer)
	}
	custodyFacts, ok := s.custody.Facts()
	if !ok {
		s.failLocked()
		return nil, fmt.Errorf("%w: registration facts unavailable", ErrProducer)
	}

	bound, ok := s.custody.bindActive(assignment)
	if !ok {
		if !s.custody.Current() {
			s.failLocked()
		}
		return nil, fmt.Errorf("%w: sealed active assignment did not join original registration", ErrProducer)
	}
	facts, ok := bound.Facts()
	if !ok || facts.RunnerAgentID != custodyFacts.Row.AgentID ||
		facts.Job.Attempt.Source != custodyFacts.Enrolled.GitHubSource ||
		facts.Job.Attempt.RepositoryID != custodyFacts.Enrolled.GitHubRepositoryID ||
		facts.StartedAt.IsZero() {
		return nil, fmt.Errorf("%w: sealed active assignment inconsistent with original enrollment", ErrProducer)
	}

	snap, err := s.ring.snapshotForPromotion(s.key)
	if err != nil {
		return nil, fmt.Errorf("%w: no valid provisional observations for opening bracket", ErrProducer)
	}
	openPt, inWindow, err := selectProvisionalBracket(snap, facts.StartedAt.UTC())
	if err != nil {
		return nil, err
	}
	d, err := s.custody.DossierFor(facts.Job)
	if err != nil {
		return nil, err
	}
	producer, err := openFromProvisional(ctx, d, openPt, inWindow)
	if err != nil {
		return nil, err
	}

	again, ok := bound.Facts()
	if !ok || again != facts || !s.custody.Current() || !freshProbeActive(ctx, time.Now()) {
		producer.Revoke()
		s.failLocked()
		return nil, fmt.Errorf("%w: assignment or custody lost during promotion", ErrProducer)
	}
	s.promoted = true
	return producer, nil
}

// Current reports whether this provisional session is still live and unpromoted.
func (s *ProvisionalSession) Current() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked || s.closed || s.promoted || s.custody == nil {
		return false
	}
	if !s.custody.Current() {
		s.failLocked()
		return false
	}
	return true
}

// Revoke permanently latches this provisional session closed and revokes its
// bound custody and registration.
func (s *ProvisionalSession) Revoke() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failLocked()
}

// Close closes this provisional session without closing the caller-owned
// OriginalCustody descriptor unless unpromoted revocation is needed.
func (s *ProvisionalSession) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if !s.promoted {
		s.ring.refuse()
	}
}

func (s *ProvisionalSession) failLocked() {
	s.revoked = true
	_ = s.ring.refuse()
	if s.custody != nil {
		s.custody.Revoke()
	}
}

func (s *ProvisionalSession) checkPhysicalCustody() (*os.File, string, int, uint64, bool) {
	if s.custody == nil || !s.custody.Current() {
		return nil, "", 0, 0, false
	}
	s.custody.mu.Lock()
	if !s.custody.currentLocked() {
		s.custody.mu.Unlock()
		return nil, "", 0, 0, false
	}
	cgroup := s.custody.cgroup
	bootID := s.custody.runtime.BootID
	initPID := s.custody.initPID
	startTick := s.custody.runtime.ProcessStartTicks
	dev, ino := s.custody.dev, s.custody.ino
	s.custody.mu.Unlock()

	if boot, err := bootIDReader(); err != nil || boot != bootID {
		return nil, "", 0, 0, false
	}
	if ticks, err := ticksReader(initPID); err != nil || ticks != startTick {
		return nil, "", 0, 0, false
	}
	if !cgroupAliveChecker(cgroup, dev, ino) {
		return nil, "", 0, 0, false
	}
	return cgroup, bootID, initPID, startTick, true
}

// selectProvisionalBracket finds the latest pre-start opening point at or
// before startedAt within MaxJobResourceGap and extracts any subsequent
// non-straddling in-window points up to maxPoints. Missing or evicted pre-start
// brackets and excessive gaps or point counts refuse closed.
func selectProvisionalBracket(snap provisionalRingSnapshot, startedAt time.Time) (provisionalRingPoint, []Point, error) {
	return selectProvisionalBracketBounded(snap, startedAt, time.Time{}, maxPoints)
}

func selectProvisionalBracketBounded(snap provisionalRingSnapshot, startedAt, endedAt time.Time, limit int) (provisionalRingPoint, []Point, error) {
	if len(snap.points) == 0 || startedAt.IsZero() || limit <= 0 {
		return provisionalRingPoint{}, nil, fmt.Errorf("%w: provisional opening bracket missing", ErrProducer)
	}
	openIdx := -1
	for i, rp := range snap.points {
		if !rp.point.After.UTC().After(startedAt) {
			openIdx = i
		} else {
			break
		}
	}
	if openIdx < 0 {
		// Either capture started after job start or ring eviction dropped the
		// pre-start opening point; never backdate or reconstruct.
		return provisionalRingPoint{}, nil, fmt.Errorf("%w: no pre-start opening observation in provisional buffer", ErrProducer)
	}
	openPt := snap.points[openIdx]
	if startedAt.Sub(openPt.point.After.UTC()) > cihealth.MaxJobResourceGap {
		return provisionalRingPoint{}, nil, fmt.Errorf("%w: opening observation outside allowed cadence before job start", ErrProducer)
	}
	inWindow := make([]Point, 0, min(limit, len(snap.points)-openIdx-1))
	for i := openIdx + 1; i < len(snap.points); i++ {
		pt := snap.points[i].point
		// The retained ring is strictly ordered by completed observations.
		// Do not count a post-end/straddling point against the job bound.
		if !endedAt.IsZero() && pt.After.UTC().After(endedAt) {
			break
		}
		if pt.Before.UTC().Before(startedAt) {
			// Straddling point (began before job start, finished after): never served.
			continue
		}
		if len(inWindow) >= limit {
			return provisionalRingPoint{}, nil, fmt.Errorf("%w: provisional in-window point bound exceeded", ErrProducer)
		}
		inWindow = append(inWindow, clonePoint(pt))
	}
	return openPt, inWindow, nil
}
