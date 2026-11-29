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

const workflowResourceReadBudget = 2 * time.Second

type workflowResourceCandidate struct {
	enrollment context.Context
	selection  cihealth.WorkflowResourceSelection
	ready      bool
}

// A stalled local owner may ignore cancellation. Let the timing caller return
// on its deadline, but keep the slot until the actual reader returns. The
// worker can only return a candidate, never publish (including a late reply).
func (c *ciHealthRuntime) readWorkflowResourceCandidate(ctx context.Context, observed cihealthsource.WorkflowTrendsSnapshot, at time.Time, targets []cihealthsource.HistoryExpectation) (workflowResourceCandidate, bool) {
	source := c.resourceSource
	if source == nil || ctx.Err() != nil || !observed.Current() || !c.resourceBusy.CompareAndSwap(false, true) {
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
		if ctx.Err() != nil || !observed.Current() {
			return
		}
		enrollment, sel, err := source.ReadWorkflowSelection(ctx, at, targets)
		if err == nil && ctx.Err() == nil && observed.Current() {
			out = workflowResourceCandidate{enrollment: enrollment, selection: sel, ready: true}
		}
	}()
	select {
	case <-ctx.Done():
		return workflowResourceCandidate{}, false
	case out := <-done:
		return out, out.ready && ctx.Err() == nil && observed.Current()
	}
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
	if c.resourceSource == nil {
		// Actual stock source: do not promote coincident timestamps or a hostname
		// into an association. Distinguish this from a failed or expired read.
		if c.sizing.PublishMissingProducer(observed) != nil {
			c.sizing.Withdraw()
		}
		return
	}
	read, cancel := context.WithTimeout(ctx, workflowResourceReadBudget)
	defer cancel()
	candidate, ok := c.readWorkflowResourceCandidate(read, observed, at, targets)
	if !ok || c.sizing.PublishObservedWorkflowResources(read, candidate.enrollment, observed, candidate.selection) != nil {
		c.sizing.Withdraw()
	}
}
