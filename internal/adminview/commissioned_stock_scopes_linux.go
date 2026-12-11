//go:build linux

package adminview

import (
	"context"
	"encoding/json"
	"slices"
	"sort"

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
	recipe := stager.PoolRecipeID()
	if recipe != "" && (!admission.ValidOnboardingRequestID(recipe) || stager.HostID() != pin.HostID) {
		return ErrConfiguration
	}
	for _, sc := range h.stockScopes {
		c := sc.handoff
		if recipe != "" && recipe == c.stager.PoolRecipeID() {
			return ErrConfiguration
		}
		if c.handoff.RepositoryID() == id && (c.handoff.LinkID() != handoff.LinkID() || c.pin.HostID == pin.HostID || c.target == target || c.stager.PoolRecipeID() == recipe) {
			return ErrConfiguration
		}
	}
	if h.stockScopes == nil {
		h.stockScopes = map[string]commissionedStockScope{}
	}
	h.stockScopes[stockRecipeKey(id, recipe)] = commissionedStockScope{&stockRepositoryHandoffControl{target: target, pin: pin, handoff: handoff, stager: stager}, newStockStageControl(target, stager, checkEnrollment)}
	return nil
}

func (h *Handler) commissionedRepositoryIDs(target string) []string {
	var ids []string
	for _, scope := range h.stockScopes {
		id := scope.handoff.handoff.RepositoryID()
		if target == "" || scope.handoff.target == target {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func stockRecipeKey(repo, recipe string) string { return repo + "\x00" + recipe }

func (h *Handler) stockScopeForTarget(repo, target string) commissionedStockScope {
	for _, sc := range h.stockScopes {
		if sc.handoff.handoff.RepositoryID() == repo && sc.handoff.target == target {
			return sc
		}
	}
	return commissionedStockScope{}
}

type stockPoolRecipeChoice struct {
	ID   string `json:"id"`
	Host string `json:"host"`
}

func (h *Handler) stockPoolRecipeChoices(repo string) []stockPoolRecipeChoice {
	var choices []stockPoolRecipeChoice
	for _, sc := range h.stockScopes {
		c := sc.handoff
		if c.handoff.RepositoryID() == repo {
			choices = append(choices, stockPoolRecipeChoice{c.stager.PoolRecipeID(), c.pin.HostID})
		}
	}
	if len(choices) < 2 {
		return nil
	}
	sort.Slice(choices, func(i, j int) bool { return choices[i].ID < choices[j].ID })
	return choices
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
