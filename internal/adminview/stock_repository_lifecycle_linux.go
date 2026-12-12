//go:build linux

package adminview

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

type stockRepositoryLifecycleView struct {
	PoolRecipeID     string                             `json:"pool_recipe_id,omitempty"`
	NewRoute         *admission.StockRouteReview        `json:"new_route,omitempty"`
	PreparedRoute    *admission.StockRouteActivationPin `json:"prepared_route,omitempty"`
	Status           string                             `json:"status"`
	RepositoryID     string                             `json:"repository_id"`
	PoolID           string                             `json:"pool_id,omitempty"`
	Provider         string                             `json:"provider,omitempty"`
	HostID           string                             `json:"host_id,omitempty"`
	ObservedAt       time.Time                          `json:"observed_at,omitempty"`
	PolicyLinkReady  bool                               `json:"policy_link_ready"`
	DormantLinkReady bool                               `json:"dormant_link_ready"`
	DormantRevision  int64                              `json:"dormant_revision,omitempty"`
}

func (h *Handler) matchStockRepository(repoID string) *stockRepositoryHandoffControl {
	return h.matchStockPoolRecipe(repoID, "")
}

func (h *Handler) matchStockPoolRecipe(repoID, recipe string) *stockRepositoryHandoffControl {
	if c := h.stockRepositoryHandoff; recipe == "" && c != nil && c.handoff.RepositoryID() == repoID {
		return c
	}
	return h.stockScopes[stockRecipeKey(repoID, recipe)].handoff
}

func (h *Handler) stockRepositoryLifecycle(ctx context.Context, summary admission.RepositoryLifecycleSummary, recipe string) *stockRepositoryLifecycleView {
	c := h.matchStockPoolRecipe(summary.RepositoryID, recipe)
	if c == nil {
		return nil
	}
	view := &stockRepositoryLifecycleView{Status: "unverified", RepositoryID: summary.RepositoryID, PoolRecipeID: recipe}
	var dormant admission.StockRepositoryDormantLink
	var dormantErr error
	if recipe == "" {
		if receipt, err := h.store.PreparedStockRoute(ctx, summary.RepositoryID); err == nil && receipt.Sequence > 0 {
			view.PreparedRoute = &receipt
		}
		dormant, dormantErr = h.store.StockRepositoryDormantLink(ctx, summary.RepositoryID)
	} else {
		view.HostID = c.pin.HostID
		// The historical stage ACK identifies the exact pool even after live
		// reads cease. It is not a fresh review or permission to retry creation.
		staged, err := c.stager.Receipt(ctx)
		if err == nil && staged.RepositoryID == summary.RepositoryID && tier2StageReceiptValid(staged) {
			view.PoolID, view.Provider = staged.PoolID, staged.ProviderName
			if receipt, err := h.store.PreparedStockPoolRoute(ctx, summary.RepositoryID, staged.PoolID, recipe); err == nil && receipt.Sequence > 0 {
				view.PreparedRoute = &receipt
			}
			dormant, dormantErr = h.store.StockPoolDormantLink(ctx, summary.RepositoryID, staged.PoolID, recipe)
		}
	}
	if dormantErr != nil {
		return view
	}
	if dormant.State == "linked" {
		view.PoolID, view.Provider, view.HostID, view.DormantRevision = dormant.PoolID, dormant.Provider, dormant.HostID, dormant.Revision
	}
	if removed, err := c.handoff.RecordedRemoval(ctx); err == nil {
		view.Status, view.ObservedAt = removed.Status, removed.ObservedAt
		return view
	}
	status, err := c.handoff.Status(ctx)
	if err != nil {
		return view
	}
	view.Status, view.ObservedAt = status.Status, status.ObservedAt
	if c.stager != nil && view.PreparedRoute == nil && (!summary.InBrokerPolicy || len(h.stockPoolRecipeChoices(summary.RepositoryID)) > 1) {
		proof, err := c.stager.ReviewVerifiedPolicyLink(ctx)
		if err == nil && proof.RepositoryID == summary.RepositoryID && proof.Route.StockRouteScope == recipe && !slices.Contains(summary.Pools, proof.PoolID) {
			if dormant.Revision != 0 && (dormant.PoolID != proof.PoolID || dormant.Provider != proof.Provider || dormant.HostID != c.pin.HostID) {
				return view
			}
			view.PoolID, view.Provider = proof.PoolID, proof.Provider
			view.HostID = c.pin.HostID
			enrollment, err := h.store.Tier2StockStageEnrollment(ctx, c.pin)
			if err == nil && dormant.State == "linked" {
				if review, err := h.store.ReviewNewStockRoute(ctx, c.pin, enrollment, proof.Route, proof.ObservedAt); err == nil {
					view.NewRoute = &review
				}
			}
			view.DormantLinkReady = err == nil && dormant.Revision == 0
			view.PolicyLinkReady = recipe == "" && err == nil && (dormant.Revision == 0 || dormant.EnrollmentID == enrollment.ID) &&
				h.store.StockRepositoryPolicyLinkReady(ctx, c.pin, proof.RepositoryID, proof.PoolID, proof.Provider)
		}
	}
	return view
}

func (h *Handler) linkStockRepositoryPolicy(ctx context.Context, req repositoryPolicyRequest) (any, error) {
	c := h.matchStockPoolRecipe(req.RepositoryID, req.PoolRecipeID)
	if c == nil || c.stager == nil {
		return nil, admission.ErrDenied
	}
	if !c.mu.TryLock() {
		return nil, admission.ErrBrokerConflict
	}
	defer c.mu.Unlock()
	enrollment, err := h.store.Tier2StockStageEnrollment(ctx, c.pin)
	if err != nil || (req.StageOnly && (req.HostID != enrollment.HostID || req.DormantRevision != 0)) {
		return nil, admission.ErrDenied
	}
	proof, err := c.stager.ReviewVerifiedPolicyLink(ctx)
	if err != nil || proof.PoolID != req.PoolID || proof.RepositoryID != req.RepositoryID || proof.Route.StockRouteScope != req.PoolRecipeID {
		return nil, garmmanagement.ErrStockRepositoryHandoff
	}
	if req.NewRouteReviewSHA256 != "" {
		if req.StageOnly || req.HostID != enrollment.HostID || req.DormantRevision <= 0 {
			return nil, admission.ErrDenied
		}
		receipt, err := h.store.PrepareNewStockRoute(ctx, c.pin, enrollment, proof.Route, proof.ObservedAt, req.Revision, req.DormantRevision, req.NewRouteReviewSHA256, req.Reason)
		if err != nil {
			return nil, err
		}
		return map[string]any{"sequence": receipt.Sequence, "pool_id": receipt.PoolID, "host_id": enrollment.HostID, "repository_id": proof.RepositoryID, "review_sha256": req.NewRouteReviewSHA256}, nil
	}
	if req.StageOnly {
		if req.PoolRecipeID != "" {
			return h.store.StageStockPoolLink(ctx, c.pin, enrollment, proof.Route, req.Reason, proof.ObservedAt)
		}
		return h.store.StageStockRepositoryLink(ctx, c.pin, enrollment, proof.RepositoryID, proof.PoolID, proof.Provider, req.Reason, proof.ObservedAt)
	}
	if req.PoolRecipeID != "" {
		return nil, admission.ErrDenied
	}
	revision, err := h.store.LinkStockRepositoryPolicy(ctx, c.pin, enrollment, req.Revision, req.DormantRevision, proof.RepositoryID, proof.PoolID, proof.Provider, req.Reason, proof.ObservedAt)
	return map[string]any{"linked": true, "repository_id": req.RepositoryID, "pool_id": req.PoolID, "policy_revision": revision}, err
}

func repositoryPolicyError(err error) (int, string) {
	switch {
	case errors.Is(err, admission.ErrBrokerConflict):
		return http.StatusConflict, "policy changed; refresh repository lifecycle and review"
	case errors.Is(err, admission.ErrDenied), errors.Is(err, garmmanagement.ErrStockRepositoryHandoff):
		return http.StatusUnprocessableEntity, "exact verified registration, disabled pool and reviewed pool assignment are required"
	default:
		return http.StatusServiceUnavailable, "repository policy outcome unavailable; refresh before another change"
	}
}

func (h *Handler) stockRepositorySettingsAllowed(ctx context.Context, c *stockRepositoryHandoffControl, change GarmChange) bool {
	if c.stager == nil {
		return false
	}
	repoID := c.handoff.RepositoryID()
	if change.Pool == nil && change.Target != repoID {
		return false
	}
	receipt, err := c.stager.Receipt(ctx)
	if err != nil || receipt.RepositoryID != repoID || (change.Pool != nil && change.Target != receipt.PoolID) {
		return false
	}
	if !h.store.StockRepositoryPolicyLinked(ctx, repoID, receipt.PoolID, receipt.ProviderName) {
		return false
	}
	_, err = c.handoff.Status(ctx)
	return err == nil
}
