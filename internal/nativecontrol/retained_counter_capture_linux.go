//go:build linux

package nativecontrol

import (
	"context"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
)

const (
	ownerCaptureLifetime      = 2 * time.Hour
	ownerSealLifetime         = 2 * time.Minute
	ownerCaptureMaxClockDrift = time.Second
)

// Continues after a disconnected RPC, but never after the original owner
// process. This optional local helper is not called by START or STOP.
type retainedOwnerCapture struct {
	mu        sync.Mutex // taken after the execution lock; timer never enters owner/exec locks
	owner     *executionOwner
	execution *ownerExecution
	client    *nativeapi.Client
	permit    string
	workload  nativeapi.WorkloadCounterIdentity
	launch    nativeapi.ProtectedLaunchFacts
	cancel    context.CancelFunc
	timer     *time.Timer
	local     nativeapi.NeutralWorkloadCapture
	state     retainedCaptureState
}

type retainedCapturePhase uint8

const (
	capturePending retainedCapturePhase = iota
	captureActive
	captureSealed
	captureConsumed
	captureRevoked
)

type retainedCaptureState struct {
	phase                  retainedCapturePhase
	began, sealed, expires time.Time
	samples                jobcounters.ProvisionalSnapshot
}

// neutralSealedMeasurement remains process-local and one-use; it is not a
// trust assertion about job identity, worker execution or resource usage.
type neutralSealedMeasurement struct {
	initial                                        nativeapi.ProtectedLaunchFacts
	captureStartedAt, captureSealedAt              time.Time
	stopClaimID, stopIntentDigest, stopOperationID string
	snapshot                                       jobcounters.ProvisionalSnapshot
}

func (o *executionOwner) captureExecution(permit string) *ownerExecution {
	if o == nil || !permitID(permit) {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.permits[permit]
}

// beginRetainedCapture claims the optional capture slot once on the original
// owner execution. request is used only for setup/refusal: a failed response
// never leaves an unbounded or caller-controlled capture lifetime.
func (o *executionOwner) beginRetainedCapture(request context.Context, permit string, launch admission.NativeCounterLaunch) (*retainedOwnerCapture, error) {
	if request == nil || request.Err() != nil {
		return nil, ErrControl
	}
	x := o.captureExecution(permit)
	if x == nil {
		return nil, ErrControl
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.retainedCounters != nil {
		return nil, ErrControl
	}
	h := &retainedOwnerCapture{owner: o, execution: x, client: o.api, permit: permit, workload: x.counterWorkload}
	x.retainedCounters = h // even a failed/ambiguous attempt cannot be retried
	h.mu.Lock()
	defer h.mu.Unlock()
	f, ok := launch.Facts()
	if !ok || !h.originalLocked() || f.PolicyDigest != h.client.PolicyDigest() ||
		!usableLaunchForCapture(f, h.workload, x.bootstrapRecord.LaunchSHA256) ||
		(x.retirement != nil && (x.retirement.stopUsed || x.retirement.deleteUsed)) || request.Err() != nil {
		h.revokeLocked()
		return nil, ErrControl
	}
	now := time.Now()
	// Detached from the request with an owner-bounded lifetime. The sampler
	// independently checks the original pidfd and cgroup on each read.
	life, cancel := newOwnerCounterLifetime(now)
	h.launch, h.cancel = f, cancel
	h.state = retainedCaptureState{phase: captureActive, began: now, expires: now.Add(ownerCaptureLifetime)}
	local, err := h.workload.BeginNeutralWorkloadCapture(life)
	if err != nil {
		h.revokeLocked()
		return nil, ErrControl
	}
	h.local = local
	if refreshed, active := launch.Facts(); !active || refreshed != f || !h.workload.Current() || !h.originalLocked() {
		h.revokeLocked()
		return nil, ErrControl
	}
	if !h.installInitialTimerLocked(life, time.Now()) || life.Err() != nil || !h.state.currentAt(time.Now()) {
		h.revokeLocked()
		return nil, ErrControl
	}
	return h, nil
}

// installInitialTimerLocked must be called with h.mu held. Even if the
// callback starts immediately, it cannot clear state before timer assignment.
// Require a live monotonic deadline, not merely a wall timestamp that might
// have shifted while the first provider read was in progress.
func (h *retainedOwnerCapture) installInitialTimerLocked(life context.Context, now time.Time) bool {
	deadline, bounded := life.Deadline()
	if h.state.phase != captureActive || h.timer != nil || life.Err() != nil ||
		!bounded || !deadline.Equal(h.state.expires) || deadline == deadline.Round(0) ||
		now == now.Round(0) || h.state.began == h.state.began.Round(0) || h.state.expires == h.state.expires.Round(0) ||
		!h.state.currentAt(now) {
		return false
	}
	delay := h.state.expires.Sub(now)
	if delay <= 0 {
		return false
	}
	h.timer = time.AfterFunc(delay, h.revoke)
	return true
}

func newOwnerCounterLifetime(began time.Time) (context.Context, context.CancelFunc) {
	return context.WithDeadline(context.Background(), began.Add(ownerCaptureLifetime))
}

func usableLaunchForCapture(f nativeapi.ProtectedLaunchFacts, w nativeapi.WorkloadCounterIdentity, digest string) bool {
	dev, ino, err := w.WorkloadCgroupIdentity()
	return err == nil && launchMatchesRetained(f, w.ResourceID(), w.Name(), w.DaemonIdentity().DomainID(), w.BootID(), w.StartTicks(), dev, ino, w.CreatedAt(), digest)
}

func launchMatchesRetained(f nativeapi.ProtectedLaunchFacts, id, name, domain, boot string, ticks, dev, ino uint64, created time.Time, digest string) bool {
	return f.ResourceID != "" && f.ResourceID == id && f.NativeName != "" && f.NativeName == name && f.DomainID != "" && f.DomainID == domain &&
		f.BootID != "" && f.BootID == boot && ticks != 0 && f.StartTicks == ticks &&
		ino != 0 && f.CgroupInode == ino && f.CgroupDevice == dev &&
		f.RunnerAgentID > 0 && hash(digest) && f.ManifestSHA256 == digest && !created.IsZero() && !f.IntentAt.Before(created) && !f.ReadAt.Before(f.IntentAt)
}

// originalLocked requires the original owner execution lock. Identity is a
// held capability and not replaceable by equality of name or resource UUID.
func (h *retainedOwnerCapture) originalLocked() bool {
	x := h.execution
	if h.owner == nil || h.client == nil || h.owner.api != h.client || x == nil || x.retainedCounters != h ||
		h.owner.captureExecution(h.permit) != x || x.counterWorkload != h.workload || x.create == nil || x.start == nil {
		return false
	}
	id := h.workload.ResourceID()
	env := x.parent.Envelope
	return id != "" && env.PermitID == h.permit && env.DomainID == h.workload.DaemonIdentity().DomainID() &&
		env.NativeName == h.workload.Name() && env.PolicyDigest == h.client.PolicyDigest() &&
		x.create.current.Outcome == "succeeded" && x.create.current.ResourceID == id &&
		x.start.current.Outcome == "succeeded" && x.start.current.ResourceID == id &&
		x.bootstrapRecord.Outcome == "verified" && x.bootstrapRecord.ResourceID == id &&
		x.bootstrapRecord.EnvelopeDigest == x.parent.EnvelopeDigest
}

// sealBeforeStop must be called before entering the existing guarded STOP
// path. It does not stop, retry, or grant authority; on unknown state omit.
func (h *retainedOwnerCapture) sealBeforeStop(o *executionOwner) error {
	if h == nil || h.execution == nil {
		return ErrControl
	}
	x := h.execution
	x.mu.Lock()
	defer x.mu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.state.phase != captureActive {
		return ErrControl
	}
	if o != h.owner || !h.originalLocked() || (x.retirement != nil && (x.retirement.stopUsed || x.retirement.deleteUsed)) ||
		!h.state.currentAt(time.Now()) || !h.workload.Current() {
		h.revokeLocked()
		return ErrControl
	}
	points, err := h.local.Seal(h.workload)
	now := time.Now()
	// Recheck the held guest after the seal; never replace a failed final
	// read or keep observations after a lost epoch.
	if err != nil || !h.workload.Current() || !h.originalLocked() || !h.state.sealAt(now, points) {
		h.revokeLocked()
		return ErrControl
	}
	h.timer.Stop()
	h.timer = time.AfterFunc(time.Until(h.state.expires), h.revoke)
	return nil
}

// takeAfterCleanStop transfers the one neutral seal only following the same
// original owner's positively matched, guarded STOP. No Incus read, new
// authority or API is added. An accepted (not settled) STOP gives no data.
func (h *retainedOwnerCapture) takeAfterCleanStop(o *executionOwner, stop observedStopKey) (neutralSealedMeasurement, error) {
	if h == nil || h.execution == nil || !hash(stop.claim) {
		return neutralSealedMeasurement{}, ErrControl
	}
	x := h.execution
	x.mu.Lock()
	defer x.mu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.state.phase != captureSealed {
		return neutralSealedMeasurement{}, ErrControl
	}
	now := time.Now()
	if o != h.owner || !h.originalLocked() || !h.state.currentAt(now) {
		h.revokeLocked()
		return neutralSealedMeasurement{}, ErrControl
	}
	if x.retirement == nil || !x.retirement.stopUsed || x.retirement.stop == nil {
		return neutralSealedMeasurement{}, ErrControl
	}
	t := x.retirement
	z := t.stop
	if t.deleteUsed || z.claim.ID != stop.claim || !retirementMatches(x, t.intent) || !capturedStopMatches(z, h.permit, h.workload.ResourceID(), h.state.sealed, now) {
		h.revokeLocked()
		return neutralSealedMeasurement{}, ErrControl
	}
	if z.current.Outcome == "accepted" {
		return neutralSealedMeasurement{}, ErrControl
	}
	if z.current.Outcome != "succeeded" || z.operation.Outcome() != "succeeded" || exactObservedStop(x, z) != stop {
		h.revokeLocked()
		return neutralSealedMeasurement{}, ErrControl
	}
	samples, ok := h.state.takeAt(now)
	if !ok {
		h.revokeLocked()
		return neutralSealedMeasurement{}, ErrControl
	}
	out := neutralSealedMeasurement{
		initial: h.launch, captureStartedAt: h.state.began.UTC(), captureSealedAt: h.state.sealed.UTC(),
		stopClaimID: z.claim.ID, stopIntentDigest: z.claim.IntentDigest, stopOperationID: z.operation.OperationID(),
		snapshot: samples,
	}
	h.stopLocalLocked()
	return out, nil
}

func capturedStopMatches(s *ownerRetirementStep, permit, id string, sealed, now time.Time) bool {
	return s != nil && hash(s.claim.ID) && hash(s.claim.IntentDigest) && hash(s.claim.RequestDigest) &&
		s.claim.PermitID == permit && s.claim.Step == admission.NativeRetireStop &&
		s.claim.ClaimedAt.After(sealed.UTC()) && !s.claim.ClaimedAt.After(now.UTC()) &&
		s.current.PermitID == permit && s.current.ClaimID == s.claim.ID && s.current.IntentDigest == s.claim.IntentDigest &&
		s.current.ResourceID == id && s.current.RequestDigest == s.claim.RequestDigest && s.current.Step == admission.NativeRetireStop &&
		s.accepted.Outcome == "accepted" && s.accepted.PermitID == permit && s.accepted.ClaimID == s.claim.ID &&
		s.accepted.OperationID == s.current.OperationID && s.accepted.ResourceID == id && s.operation.Valid() &&
		s.operation.Step() == admission.NativeRetireStop && s.operation.ResourceID() == id && s.operation.OperationID() == s.current.OperationID
}

func (h *retainedOwnerCapture) revoke() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.revokeLocked()
}
func (h *retainedOwnerCapture) revokeLocked() {
	if h.state.phase != captureConsumed {
		h.state.phase = captureRevoked
	}
	h.state.samples = jobcounters.ProvisionalSnapshot{}
	h.stopLocalLocked()
}
func (h *retainedOwnerCapture) stopLocalLocked() {
	if h.timer != nil {
		h.timer.Stop()
		h.timer = nil
	}
	if h.cancel != nil {
		h.cancel()
		h.cancel = nil
	}
	h.local.Close()
	h.local = nativeapi.NeutralWorkloadCapture{}
}
func (s *retainedCaptureState) currentAt(now time.Time) bool {
	if s.began.IsZero() || !now.Before(s.expires) || !now.UTC().Before(s.expires.UTC()) || now.Before(s.began) || now.UTC().Before(s.began.UTC()) {
		return false
	}
	drift := now.UTC().Sub(s.began.UTC()) - now.Sub(s.began)
	return drift <= ownerCaptureMaxClockDrift && drift >= -ownerCaptureMaxClockDrift
}
func (s *retainedCaptureState) sealAt(now time.Time, points jobcounters.ProvisionalSnapshot) bool {
	if s.phase != captureActive || !s.currentAt(now) || points.Truncated || len(points.Points) < 2 || len(points.Points) > cihealth.MaxAllocationWindowPoints ||
		points.Points[0].Before.IsZero() || points.Points[len(points.Points)-1].After.IsZero() ||
		points.Points[0].Before.Before(s.began.UTC()) || points.Points[len(points.Points)-1].After.After(now.UTC()) {
		return false
	}
	s.phase, s.sealed, s.samples = captureSealed, now, points
	if until := now.Add(ownerSealLifetime); until.Before(s.expires) {
		s.expires = until
	}
	return true
}
func (s *retainedCaptureState) takeAt(now time.Time) (jobcounters.ProvisionalSnapshot, bool) {
	if s.phase != captureSealed || now.Before(s.sealed) || now.UTC().Before(s.sealed.UTC()) || !s.currentAt(now) {
		return jobcounters.ProvisionalSnapshot{}, false
	}
	observed := s.samples
	s.samples = jobcounters.ProvisionalSnapshot{}
	s.phase = captureConsumed
	return observed, true
}
