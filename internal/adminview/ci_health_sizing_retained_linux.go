package adminview

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
)

// PublishRetainedWorkflowResources reads completions and outcomes from the
// independently owned timing store, not from the usage producer. Revoking
// enrollment or replacing timing history invalidates the dashboard response.
// The source owner must cancel enrollment for metadata/usage revocation.
func (s *CISizingSnapshot) PublishRetainedWorkflowResources(enrollment context.Context, h *cihealth.History, sel cihealth.WorkflowResourceSelection) error {
	if s == nil || enrollment == nil || enrollment.Done() == nil || enrollment.Err() != nil || !s.withinScopes(sel.Key.Scope) {
		return ErrConfiguration
	}
	ad, report, rev, err := h.ReviewRetainedWorkflowResources(enrollment, sel)
	if err != nil {
		return errCIProjection
	}
	return s.publish(sel.Window.AsOf, ad, &report, enrollment.Done(), rev.Current, nil)
}

// PrepareObservedWorkflowResources binds the worker's actual retained scope
// and revision to the separately revocable usage/metadata enrollment. It
// separates the retained-store validation from the caller's short publication
// critical section. The returned function does no retained-store I/O and
// rechecks expiry and revision before publishing.
func (s *CISizingSnapshot) PrepareObservedWorkflowResources(ctx, enrollment context.Context, timing cihealthsource.WorkflowTrendsSnapshot, selection cihealth.WorkflowResourceSelection) (func() error, error) {
	if s == nil || enrollment == nil || enrollment.Done() == nil || enrollment.Err() != nil || !s.withinScopes(selection.Key.Scope) {
		return nil, ErrConfiguration
	}
	a, h, current, err := timing.ReviewResourceSelection(ctx, selection)
	if err != nil {
		return nil, errCIProjection
	}
	expires := timing.ResourceDeadline()
	if d, ok := enrollment.Deadline(); ok && d.Before(expires) {
		expires = d.UTC()
	}
	if cap := selection.Window.AsOf.Add(ciDisplayLifetime); cap.Before(expires) {
		expires = cap.UTC()
	}
	if !expires.After(selection.Window.AsOf) || ctx.Err() != nil {
		return nil, errCIProjection
	}
	return func() error {
		if ctx.Err() != nil || enrollment.Err() != nil {
			return errCIProjection
		}
		return s.publish(selection.Window.AsOf, a, &h, enrollment.Done(), current, &expires)
	}, nil
}

// PublishMissingProducer is a scoped status about this generation, not a
// measured observation. It never substitutes zeroes for unknown resources.
func (s *CISizingSnapshot) PublishMissingProducer(t cihealthsource.WorkflowTrendsSnapshot) error {
	at, targets, ok := t.ResourceReviewTargets()
	if s == nil || !ok || len(targets) == 0 {
		return errCIProjection
	}
	for _, target := range targets {
		if !s.withinScopes(cihealth.TrendScope(target.Scope)) {
			return ErrConfiguration
		}
	}
	expiry := t.ResourceDeadline()
	lease := s.begin(at)
	if lease == nil {
		return errCIProjection
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validAtLocked(at) || !expiry.After(at) || !s.checked.Before(expiry) || lease != s.generation || !t.Current() {
		return errCIProjection
	}
	s.latest, s.expiresAt, s.generation, s.historyLease, s.revisionCurrent = at, expiry, &ciSizingGeneration{}, nil, t.Current
	s.body = []byte(`{"state":"unavailable","sizing":null,"reason":"no_qualified_workflow_resource_source"}`)
	return nil
}
