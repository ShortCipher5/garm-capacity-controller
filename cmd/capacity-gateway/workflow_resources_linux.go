package main

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
)

// The qualified capture/metadata owner supplies one reviewed cohort at this
// exact retained generation. This is a bounded local read; implementations
// must honor cancellation, never perform remote collection, and return an
// independently revocable enrollment. Nothing deserializes trustworthy facts
// or capability declarations from an HTTP client, CLI flags, or config.
type workflowResourceSource interface {
	ReadWorkflowSelection(context.Context, time.Time, []cihealthsource.HistoryExpectation) (context.Context, cihealth.WorkflowResourceSelection, error)
}

type workflowResourceOwner struct{ source workflowResourceSource }

// Only the trusted startup composer can supply an owner. Attachment takes no
// action on the owner: it is used later, only after a positive committed cycle
// of the exact independently reviewed timing store.
func (c *ciHealthRuntime) attachWorkflowResourceSource(src workflowResourceSource) error {
	if src == nil {
		return nil // The stock binary still has no qualified owner.
	}
	if c == nil || c.sizing == nil || c.source == nil || !c.source.LifetimeActive() {
		return errCIHealthConfiguration
	}
	c.historyMu.Lock()
	defer c.historyMu.Unlock()
	if c.history == nil || c.historyDisabled || !c.historyTrends ||
		!c.resourceSource.CompareAndSwap(nil, &workflowResourceOwner{source: src}) {
		return errCIHealthConfiguration
	}
	return nil
}

const workflowResourceReadBudget = 2 * time.Second

type workflowResourceCandidate struct {
	enrollment context.Context
	selection  cihealth.WorkflowResourceSelection
	ready      bool
}

// A stalled local owner may ignore cancellation. Let the timing caller return
// on its deadline, but keep the slot until the actual reader returns. The
// worker can only return a candidate, never publish (including a late reply).
func (c *ciHealthRuntime) readWorkflowResourceCandidate(ctx context.Context, owner *workflowResourceOwner, observed cihealthsource.WorkflowTrendsSnapshot, at time.Time, targets []cihealthsource.HistoryExpectation) (workflowResourceCandidate, bool) {
	active := func() bool { return ctx.Err() == nil && c.resourceSource.Load() == owner && observed.Current() }
	if owner == nil || !active() || !c.resourceBusy.CompareAndSwap(false, true) {
		return workflowResourceCandidate{}, false
	}
	done := make(chan workflowResourceCandidate, 1)
	go func() {
		var out workflowResourceCandidate
		defer func() {
			// A faulty optional producer may not stop the timing service.
			if recover() != nil {
				out = workflowResourceCandidate{}
			}
			c.resourceBusy.Store(false)
			done <- out
		}()
		if !active() {
			return
		}
		enrollment, sel, err := owner.source.ReadWorkflowSelection(ctx, at, targets)
		if err == nil && active() {
			out = workflowResourceCandidate{enrollment: enrollment, selection: sel, ready: true}
		}
	}()
	select {
	case <-ctx.Done():
		return workflowResourceCandidate{}, false
	case out := <-done:
		return out, out.ready && active()
	}
}

// The final in-memory publication and detachment use the same boundary.
// Do not hold it during the producer call or the retained storage review.
func (c *ciHealthRuntime) publishWithAttachedWorkflowOwner(owner *workflowResourceOwner, publish func() error) bool {
	c.historyMu.Lock()
	defer c.historyMu.Unlock()
	return !c.historyDisabled && c.history != nil && c.historyTrends && c.resourceSource.Load() == owner && publish() == nil
}

func (c *ciHealthRuntime) publishWorkflowResources(ctx context.Context, observed cihealthsource.WorkflowTrendsSnapshot) {
	if c.sizing == nil {
		return
	}
	at, targets, ok := observed.ResourceReviewTargets()
	if !ok || ctx.Err() != nil {
		c.sizing.Withdraw()
		return
	}
	owner := c.resourceSource.Load()
	if owner == nil {
		// Actual stock source: do not promote coincident timestamps or a hostname
		// into an association. Distinguish this from a failed or expired read.
		if !c.publishWithAttachedWorkflowOwner(nil, func() error { return c.sizing.PublishMissingProducer(observed) }) {
			c.sizing.Withdraw()
		}
		return
	}
	read, cancel := context.WithTimeout(ctx, workflowResourceReadBudget)
	defer cancel()
	candidate, ok := c.readWorkflowResourceCandidate(read, owner, observed, at, targets)
	if !ok {
		c.sizing.Withdraw()
		return
	}
	publish, err := c.sizing.PrepareObservedWorkflowResources(read, candidate.enrollment, observed, candidate.selection)
	if err != nil || !c.publishWithAttachedWorkflowOwner(owner, publish) {
		c.sizing.Withdraw()
	}
}
