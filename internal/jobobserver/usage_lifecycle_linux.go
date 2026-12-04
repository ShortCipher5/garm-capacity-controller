//go:build linux

package jobobserver

import (
	"context"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

const (
	maxTrackedUsageRegistrations = 256
	maxSubmittedUsagePermits     = 1024
	usageCompletionReceiptBudget = 30 * time.Second
)

// ExactCompletionUsageEvent is emitted by jobobserver strictly on an
// authoritative exact job completion after durable RecordNativeJob succeeds.
// The consumer MUST NOT block the callback; if the callback returns true, the
// consumer owns calling Release() once bounded collection finishes.
type ExactCompletionUsageEvent struct {
	Ctx          context.Context
	Release      func()
	Binding      admission.NativeRunnerBinding
	Owner        Owner
	Repository   demandrepair.Repository
	Job          cihealth.JobKey
	PageNumber   int
	Registration admission.NativeCounterRegistration
	Completion   demandrepair.ExactJobCompletion
}

// ExactUsageCompletionHook receives authoritative exact completion events for
// off-critical-path usage collection. Returning true takes ownership of
// event.Release; returning false drops the event immediately.
type ExactUsageCompletionHook func(ExactCompletionUsageEvent) bool

type usageLifecycleTracker struct {
	mu             sync.Mutex
	life           context.Context
	cancel         context.CancelFunc
	hook           ExactUsageCompletionHook
	active         map[string]admission.NativeCounterRegistration
	submitted      map[string]bool
	submittedOrder []string
	closed         bool
}

// SetExactUsageCompletionHook installs the opt-in advisory exact-job usage
// lifecycle bridge on a strict jobobserver Service (ExactRepositoryIDs must be
// enabled). Default is off (nil). Never alters jobobserver's ledger recording
// or root-fencing authority.
func (s *Service) SetExactUsageCompletionHook(life context.Context, hook ExactUsageCompletionHook) error {
	if s == nil || life == nil || life.Err() != nil || hook == nil || s.exactGitHub == nil {
		return ErrConfiguration
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.usage != nil {
		s.usage.close()
	}
	ctx, cancel := context.WithCancel(life)
	s.usage = &usageLifecycleTracker{
		life:      ctx,
		cancel:    cancel,
		hook:      hook,
		active:    make(map[string]admission.NativeCounterRegistration),
		submitted: make(map[string]bool),
	}
	return nil
}

// CloseUsageBridge revokes and clears all tracked in-memory counter
// registrations without affecting ledger state.
func (s *Service) CloseUsageBridge() {
	if s == nil {
		return
	}
	s.mu.Lock()
	u := s.usage
	s.usage = nil
	s.mu.Unlock()
	if u != nil {
		u.close()
	}
}

func (u *usageLifecycleTracker) close() {
	if u == nil {
		return
	}
	u.mu.Lock()
	u.closed = true
	u.cancel()
	regs := make([]admission.NativeCounterRegistration, 0, len(u.active))
	for k, r := range u.active {
		regs = append(regs, r)
		delete(u.active, k)
	}
	u.mu.Unlock()
	for _, r := range regs {
		r.Revoke()
	}
}

func (u *usageLifecycleTracker) forgetPermit(permit string) {
	if u == nil || permit == "" {
		return
	}
	u.mu.Lock()
	reg, ok := u.active[permit]
	delete(u.active, permit)
	u.mu.Unlock()
	if ok {
		reg.Revoke()
	}
}

// observeActiveForUsage opens/reuses the original NativeCounterRegistration
// for b and binds a sealed ActiveRunnerAssignment while the job is running.
// Any error or conflicting assignment is strictly advisory and never fails
// jobobserver.Cycle.
func (s *Service) observeActiveForUsage(ctx context.Context, repo demandrepair.Repository, b admission.NativeRunnerBinding, jobID int64) {
	u := s.usage
	if u == nil || s.exactGitHub == nil {
		return
	}
	u.mu.Lock()
	if u.closed || u.life.Err() != nil || u.submitted[b.PermitID] {
		u.mu.Unlock()
		return
	}
	reg, exists := u.active[b.PermitID]
	life := u.life
	tooMany := !exists && len(u.active) >= maxTrackedUsageRegistrations
	u.mu.Unlock()
	if tooMany {
		return
	}

	assignment, err := s.exactGitHub.ResolveExactActiveRunnerAssignment(ctx, repo.GarmID, jobID, b.Runner.RunnerID, b.Runner.Name)
	if err != nil {
		return
	}

	if !exists {
		opened, err := s.store.OpenNativeCounterRegistration(life, b.PermitID, b.ResourceID, s.exactGitHub)
		if err != nil {
			return
		}
		reg = opened
		u.mu.Lock()
		if u.closed || u.life.Err() != nil || u.submitted[b.PermitID] || len(u.active) >= maxTrackedUsageRegistrations {
			u.mu.Unlock()
			reg.Revoke()
			return
		}
		if prior, dup := u.active[b.PermitID]; dup {
			u.mu.Unlock()
			reg.Revoke()
			reg = prior
		} else {
			u.active[b.PermitID] = reg
			u.mu.Unlock()
		}
	}

	if _, ok := reg.BindActive(assignment); !ok && !reg.Current() {
		u.forgetPermit(b.PermitID)
	}
}

func (s *Service) observeExactCompletionForUsage(cycleCtx context.Context, repo demandrepair.Repository, b admission.NativeRunnerBinding, jobID int64) (demandrepair.ExactRunnerCompletionResolution, context.Context, context.CancelFunc, error) {
	u := s.usage
	if u == nil || s.exactGitHub == nil {
		res, err := s.exactGitHub.ResolveExactRunnerCompletionWithReceipt(cycleCtx, repo.GarmID, jobID, b.Runner.RunnerID, b.Runner.Name)
		return res, nil, nil, err
	}
	u.mu.Lock()
	life := u.life
	closed := u.closed || life.Err() != nil
	u.mu.Unlock()
	if closed {
		res, err := s.exactGitHub.ResolveExactRunnerCompletionWithReceipt(cycleCtx, repo.GarmID, jobID, b.Runner.RunnerID, b.Runner.Name)
		return res, nil, nil, err
	}
	// Tie the receipt context to the service's long-lived lifecycle (bounded by
	// 30s receipt TTL) rather than Cycle's per-cycle defer cancel(), so the
	// off-critical-path worker can complete collection after Cycle returns.
	receiptCtx, receiptCancel := context.WithTimeout(life, usageCompletionReceiptBudget)
	res, err := s.exactGitHub.ResolveExactRunnerCompletionWithReceipt(receiptCtx, repo.GarmID, jobID, b.Runner.RunnerID, b.Runner.Name)
	if err != nil {
		receiptCancel()
		return demandrepair.ExactRunnerCompletionResolution{}, nil, nil, err
	}
	return res, receiptCtx, receiptCancel, nil
}

func (s *Service) emitExactCompletionForUsage(repo demandrepair.Repository, b admission.NativeRunnerBinding, owner Owner, res demandrepair.ExactRunnerCompletionResolution, receiptCtx context.Context, receiptCancel context.CancelFunc) {
	releaseNow := func() {
		if receiptCancel != nil {
			receiptCancel()
		}
	}
	u := s.usage
	if u == nil || s.exactGitHub == nil || receiptCtx == nil || receiptCancel == nil {
		releaseNow()
		return
	}
	rec := res.Lifecycle().Record()
	if rec.ExactJob == nil || rec.Status != "completed" {
		releaseNow()
		return
	}
	receipt, ok := res.Completion(s.exactGitHub)
	if !ok {
		releaseNow()
		return
	}

	u.mu.Lock()
	if u.closed || u.life.Err() != nil || u.submitted[b.PermitID] {
		u.mu.Unlock()
		releaseNow()
		return
	}
	reg, hasReg := u.active[b.PermitID]
	if !hasReg || !reg.Current() {
		delete(u.active, b.PermitID)
		u.mu.Unlock()
		if hasReg {
			reg.Revoke()
		}
		releaseNow()
		return
	}
	// Deduplicate permit submission within a bounded ring: repeat cycles cannot
	// re-emit or duplicate, and durable sidecar storage independently deduplicates.
	if len(u.submittedOrder) >= maxSubmittedUsagePermits {
		evict := u.submittedOrder[0]
		u.submittedOrder = u.submittedOrder[1:]
		delete(u.submitted, evict)
	}
	u.submitted[b.PermitID] = true
	u.submittedOrder = append(u.submittedOrder, b.PermitID)
	delete(u.active, b.PermitID)
	hook := u.hook
	u.mu.Unlock()

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			receiptCancel()
			reg.Revoke()
		})
	}

	accepted := hook(ExactCompletionUsageEvent{
		Ctx:          receiptCtx,
		Release:      release,
		Binding:      b,
		Owner:        owner,
		Repository:   repo,
		Job:          *rec.ExactJob,
		PageNumber:   res.PageNumber(),
		Registration: reg,
		Completion:   receipt,
	})
	if !accepted {
		release()
	}
}
