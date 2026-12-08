//go:build linux

package adminview

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

type stockRepositoryLifecycleView struct {
	Status          string    `json:"status"`
	RepositoryID    string    `json:"repository_id"`
	PoolID          string    `json:"pool_id,omitempty"`
	Provider        string    `json:"provider,omitempty"`
	ObservedAt      time.Time `json:"observed_at,omitempty"`
	PolicyLinkReady bool      `json:"policy_link_ready"`
}

func (h *Handler) matchStockRepository(repoID string) *stockRepositoryHandoffControl {
	if c := h.stockRepositoryHandoff; c != nil && c.handoff.RepositoryID() == repoID {
		return c
	}
	return nil
}

func (h *Handler) stockRepositoryLifecycle(ctx context.Context, summary admission.RepositoryLifecycleSummary) *stockRepositoryLifecycleView {
	c := h.matchStockRepository(summary.RepositoryID)
	if c == nil {
		return nil
	}
	view := &stockRepositoryLifecycleView{Status: "unverified", RepositoryID: summary.RepositoryID}
	if removed, err := c.handoff.RecordedRemoval(ctx); err == nil {
		view.Status, view.ObservedAt = removed.Status, removed.ObservedAt
		return view
	}
	status, err := c.handoff.Status(ctx)
	if err != nil {
		return view
	}
	view.Status, view.ObservedAt = status.Status, status.ObservedAt
	if c.stager != nil && !summary.InBrokerPolicy {
		proof, err := c.stager.ReviewVerifiedPolicyLink(ctx)
		if err == nil {
			view.PoolID, view.Provider = proof.PoolID, proof.Provider
			view.PolicyLinkReady = h.store.StockRepositoryPolicyLinkReady(ctx, c.pin, proof.RepositoryID, proof.PoolID, proof.Provider)
		}
	}
	return view
}

func (h *Handler) linkStockRepositoryPolicy(ctx context.Context, req repositoryPolicyRequest) (int64, error) {
	c := h.matchStockRepository(req.RepositoryID)
	if c == nil || c.stager == nil {
		return 0, admission.ErrDenied
	}
	if !c.mu.TryLock() {
		return 0, admission.ErrBrokerConflict
	}
	defer c.mu.Unlock()
	proof, err := c.stager.ReviewVerifiedPolicyLink(ctx)
	if err != nil || proof.PoolID != req.PoolID || proof.RepositoryID != req.RepositoryID {
		return 0, garmmanagement.ErrStockRepositoryHandoff
	}
	return h.store.LinkStockRepositoryPolicy(ctx, c.pin, req.Revision, proof.RepositoryID, proof.PoolID, proof.Provider, req.Reason, proof.ObservedAt)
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
	policy, err := h.store.ReadRepositoryLifecycle(ctx, repoID)
	if err != nil || !policy.InBrokerPolicy || len(policy.Pools) != 1 || policy.Pools[0] != receipt.PoolID {
		return false
	}
	_, err = c.handoff.Status(ctx)
	return err == nil
}
