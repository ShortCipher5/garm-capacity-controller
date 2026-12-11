//go:build linux

package adminview

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

type commissionedStockScope struct {
	handoff *stockRepositoryHandoffControl
	stage   *tier2StockStageControl
}

func (h *Handler) ConfigureCommissionedStockScope(target string, pin admission.Tier2StockStageTargetPin, handoff *garmmanagement.StockRepositoryHandoff, stager *garmmanagement.ReviewedTier2StockStager, checkEnrollment func(context.Context) (admission.Tier2LinkEnrollmentRef, error)) error {
	if h == nil || !h.management || !h.guidedOnboarding || h.garmWrites || h.stockRepositoryHandoff != nil || h.tier2StockStage != nil || len(h.stockScopes) >= 32 ||
		!admission.ValidOnboardingProfileID(target) || !pin.Valid() || handoff == nil || stager == nil || !stager.BoundToHandoff(handoff) || checkEnrollment == nil {
		return ErrConfiguration
	}
	id := handoff.RepositoryID()
	if _, exists := h.stockScopes[id]; exists {
		return ErrConfiguration
	}
	if h.stockScopes == nil {
		h.stockScopes = map[string]commissionedStockScope{}
	}
	h.stockScopes[id] = commissionedStockScope{&stockRepositoryHandoffControl{target: target, pin: pin, handoff: handoff, stager: stager}, newStockStageControl(target, stager, checkEnrollment)}
	return nil
}

func (h *Handler) commissionedRepositoryIDs(target string) []string {
	var ids []string
	for id, scope := range h.stockScopes {
		if target == "" || scope.handoff.target == target {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

type scopedStockInput struct {
	tier2LinkInput
	RepositoryID string `json:"repository_id"`
}

func stockSelectionValid(fields map[string]json.RawMessage, id string, scoped, confirm bool) bool {
	count := 1
	if confirm {
		count += 2
	}
	if scoped {
		count++
		if fields["repository_id"] == nil || !admission.ValidOnboardingRequestID(id) {
			return false
		}
	}
	return len(fields) == count
}
