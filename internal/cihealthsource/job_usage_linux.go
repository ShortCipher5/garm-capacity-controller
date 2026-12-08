package cihealthsource

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
)

// ObservedJobUsage belongs to one exact live cycle and one independently
// retained usage observation. Its output contains only the sanitized wire.
type ObservedJobUsage struct {
	caller context.Context
	key    cihealth.JobKey
	proof  WorkflowHistoryProof
	view   cihealth.JobUsageDisplay
}

func (h *CycleHistory) ObserveJobUsage(ctx context.Context, cycle Cycle, store *cihealth.UsageAttachmentStore, cursor cihealth.HistoryCursor, job cihealth.JobKey) (ObservedJobUsage, bool) {
	var none ObservedJobUsage
	k := job.Attempt
	if !h.allows(cihealth.HistoryScope{Source: k.Source, RepositoryID: k.RepositoryID, WorkflowID: k.WorkflowID}) || h.owner != cycle.source || store == nil {
		return none, false
	}
	proof, ok := cycle.HistoryProof(job.Attempt)
	if !ok {
		return none, false
	}
	row, ok := cycle.observedJobClock(job)
	if !ok {
		return none, false
	}
	view, ok := store.ObserveDisplay(ctx, h.history, cursor, job, row, cycle.ObservedAt())
	if !ok {
		return none, false
	}
	out := ObservedJobUsage{caller: ctx, key: job, proof: proof, view: view}
	if !out.Current() {
		return none, false
	}
	return out, true
}

func (u ObservedJobUsage) Current() bool {
	if u.caller == nil || u.caller.Err() != nil {
		return false
	}
	return u.proof.current(time.Now()) && u.view.Current()
}

// ExpiresAt bounds the live source proof and retained display independently.
func (u ObservedJobUsage) ExpiresAt() time.Time {
	until := u.view.ExpiresAt()
	if u.proof.wallDeadline.Before(until) {
		return u.proof.wallDeadline
	}
	return until
}

func (u ObservedJobUsage) ForCycle(c Cycle, reader *demandobserver.CIHealthSource) (cihealth.JobKey, json.RawMessage, bool) {
	if reader == nil || c.source.observer != reader || u.proof.owner != c.source || u.proof.sealedAt != c.sealedAt || !u.Current() {
		return cihealth.JobKey{}, nil, false
	}
	wire := u.view.Wire()
	if len(wire) == 0 || !u.Current() {
		return cihealth.JobKey{}, nil, false
	}
	return u.key, wire, true
}

// OpenUsageAttachments reopens the bounded private job-usage sidecar against
// this exact owner's history instance and a caller-held reviewed root. The
// public opener enforces the documented source capability matrix, so without
// a separately qualified source it refuses before touching the directory.
// It never initializes, collects, repairs or registers a producer.
func (s *OwnedCycleHistory) OpenUsageAttachments(ctx context.Context, root *os.Root) (*cihealth.UsageAttachmentStore, error) {
	if s == nil || s.cell == nil || ctx == nil || ctx.Err() != nil || root == nil {
		return nil, ErrCycleHistory
	}
	cell := s.cell
	if cell.closing.Load() || !cell.mu.TryLock() {
		return nil, ErrCycleHistory
	}
	defer cell.mu.Unlock()
	if cell.closing.Load() || cell.history == nil || cell.history.history == nil {
		return nil, ErrCycleHistory
	}
	return cihealth.OpenUsageAttachments(ctx, cihealth.UsageAttachmentInput{Enabled: true, History: cell.history.history, Root: root})
}

// ObserveJobUsage leases one exact job's retained usage projection for a cycle
// this background owner already persisted. The committed workflow cursor is
// resolved from this exact owner, so an uncommitted or drifted scope simply
// observes nothing. The lease carries its own freshness proofs and performs
// no upstream read or storage write.
func (s *BackgroundCycleHistory) ObserveJobUsage(ctx context.Context, cycle Cycle, store *cihealth.UsageAttachmentStore, job cihealth.JobKey) (ObservedJobUsage, bool) {
	var none ObservedJobUsage
	if s == nil || s.history == nil || s.history.cell == nil || store == nil || ctx == nil || ctx.Err() != nil {
		return none, false
	}
	cell := s.history.cell
	if cell.closing.Load() || !cell.mu.TryLock() {
		return none, false
	}
	defer cell.mu.Unlock()
	if !cell.background || cell.closing.Load() || cell.history == nil {
		return none, false
	}
	k := job.Attempt
	scope := cihealth.HistoryScope{Source: k.Source, RepositoryID: k.RepositoryID, WorkflowID: k.WorkflowID}
	for _, expectation := range cell.startup {
		if expectation.Scope == scope {
			return cell.history.ObserveJobUsage(ctx, cycle, store, expectation.Cursor, job)
		}
	}
	return none, false
}
