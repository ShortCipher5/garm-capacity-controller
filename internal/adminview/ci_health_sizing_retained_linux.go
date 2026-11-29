package adminview

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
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
	return s.publish(sel.Window.AsOf, ad, &report, enrollment.Done(), rev.Current)
}
