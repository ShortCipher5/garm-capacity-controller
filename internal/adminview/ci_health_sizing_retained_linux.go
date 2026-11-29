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

// PublishObservedWorkflowResources binds the worker's actual retained scope
// and revision to the separately revocable usage/metadata enrollment.
func (s *CISizingSnapshot) PublishObservedWorkflowResources(ctx, enrollment context.Context, timing cihealthsource.WorkflowTrendsSnapshot, selection cihealth.WorkflowResourceSelection) error {
	if s == nil || enrollment == nil || enrollment.Done() == nil || enrollment.Err() != nil || !s.withinScopes(selection.Key.Scope) {
		return ErrConfiguration
	}
	a, h, current, err := timing.ReviewResourceSelection(ctx, selection)
	if err != nil {
		return errCIProjection
	}
	expires := timing.ResourceDeadline()
	if d, ok := enrollment.Deadline(); ok && d.Before(expires) {
		expires = d.UTC()
	}
	if cap := selection.Window.AsOf.Add(ciDisplayLifetime); cap.Before(expires) {
		expires = cap.UTC()
	}
	if !expires.After(selection.Window.AsOf) || ctx.Err() != nil {
		return errCIProjection
	}
	return s.publish(selection.Window.AsOf, a, &h, enrollment.Done(), current, &expires)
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
	lease := s.begin(at)
	if lease == nil {
		return errCIProjection
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validAtLocked(at) || lease != s.generation || !t.Current() {
		return errCIProjection
	}
	s.latest, s.generation, s.historyLease, s.revisionCurrent = at, &ciSizingGeneration{}, nil, t.Current
	s.body = []byte(`{"state":"unavailable","sizing":null,"reason":"no_qualified_workflow_resource_source"}`)
	return nil
}
