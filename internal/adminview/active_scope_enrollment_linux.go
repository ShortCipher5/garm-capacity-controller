//go:build linux

package adminview

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// ActiveScopeEnrollmentDraft selects a deployment-owned first-birth recipe and
// saved size. Browser callers never supply endpoints, credentials, native
// policies, or owner identities.
type ActiveScopeEnrollmentDraft struct {
	Recipe             string                 `json:"recipe"`
	RecipeRevision     string                 `json:"recipe_revision"`
	SizeProfile        string                 `json:"size_profile"`
	Resources          admission.Resources    `json:"resources"`
	HostBudget         admission.Resources    `json:"host_budget"`
	PoolBudget         admission.Resources    `json:"pool_budget"`
	GroupID            string                 `json:"group_id"`
	NewGroup           *admission.ServerGroup `json:"new_group,omitempty"`
	RepositoryWeight   uint32                 `json:"repository_weight,omitempty"`
	RepositoryPriority uint32                 `json:"repository_priority,omitempty"`
	Reason             string                 `json:"reason,omitempty"`
}

// ActiveRecipeLookup rereads the deployment-owned recipe and trust material.
// A cached catalog is suitable for display only.
type ActiveRecipeLookup func(ctx context.Context, id, bootID string) (BrokerProfileRecipe, bool)

func (h *Handler) resolveActiveBirthCandidate(ctx context.Context, draft ActiveScopeEnrollmentDraft, lookup ActiveRecipeLookup) (admission.ActiveScopeEnrollment, dircommission.Observation, stockidentity.Observation, BrokerProfileRecipe, error) {
	var enrollment admission.ActiveScopeEnrollment
	if h == nil || h.store == nil || h.fleetPolicyGeneration == 0 || lookup == nil {
		return enrollment, dircommission.Observation{}, stockidentity.Observation{}, BrokerProfileRecipe{}, ErrConfiguration
	}
	cached, listed := h.lookupRecipe(draft.Recipe)
	recipe, ok := lookup(ctx, draft.Recipe, "")
	if !listed || !ok || recipe.FirstBirth == nil || recipe.FirstBirth.Host.Scope.GroupID != draft.GroupID || brokerRecipeRevision(cached) != draft.RecipeRevision ||
		brokerRecipeRevision(recipe) != draft.RecipeRevision {
		return enrollment, dircommission.Observation{}, stockidentity.Observation{}, BrokerProfileRecipe{}, admission.ErrBrokerConflict
	}
	if !(BrokerProfileSelection{Size: draft.SizeProfile, Resources: draft.Resources}).valid() || recipe.AllowedSizes[draft.SizeProfile] != draft.Resources {
		return enrollment, dircommission.Observation{}, stockidentity.Observation{}, BrokerProfileRecipe{}, admission.ErrBrokerProfile
	}
	profiles, err := h.store.Profiles(ctx)
	if err != nil {
		return enrollment, dircommission.Observation{}, stockidentity.Observation{}, BrokerProfileRecipe{}, err
	}
	var saved admission.Resources
	found := false
	for _, p := range profiles {
		if p.Name == draft.SizeProfile {
			saved = admission.Resources{CPU: p.CPUMillis, RAM: p.RAMMiB, Disk: p.DiskMiB, Runners: 1}
			found = true
			break
		}
	}
	if !found || saved != draft.Resources {
		return enrollment, dircommission.Observation{}, stockidentity.Observation{}, BrokerProfileRecipe{}, admission.ErrBrokerProfile
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stockObs, err := stockidentity.Observe(ctx, recipe.Transport)
	if err != nil {
		return enrollment, dircommission.Observation{}, stockidentity.Observation{}, BrokerProfileRecipe{}, err
	}
	b := *recipe.FirstBirth
	hostObs, err := dircommission.Observe(ctx, b.Host.Endpoint, b.Host.ServerSPKI, b.Trust, b.Host.Scope)
	if err != nil {
		return enrollment, dircommission.Observation{}, stockidentity.Observation{}, BrokerProfileRecipe{}, err
	}
	// A trust change during either authenticated read invalidates the operation.
	if current, ok := lookup(ctx, draft.Recipe, hostObs.BootID()); !ok || brokerRecipeRevision(current) != draft.RecipeRevision {
		return enrollment, dircommission.Observation{}, stockidentity.Observation{}, BrokerProfileRecipe{}, admission.ErrBrokerConflict
	}
	act, auth, err := h.store.LookupTier1Activation(ctx)
	if err != nil || auth.Generation != h.fleetPolicyGeneration {
		return enrollment, dircommission.Observation{}, stockidentity.Observation{}, BrokerProfileRecipe{}, admission.ErrTier1WriterAuthority
	}
	req := recipe.Request
	req.SizeProfile = draft.SizeProfile
	req.ExpectedResources = saved
	req.ExpectedProfileSequence = 0
	if req.SourceIdentity == "" {
		req.SourceIdentity = stockObs.SourceIdentity()
	}
	birth := admission.NewProspectiveBirthScope(act.Spec.LineageID, hostObs, stockObs, req, saved)
	sc := birth.Scope
	enrollment = admission.ActiveScopeEnrollment{
		RecipeRevision: draft.RecipeRevision, Host: sc.Host, GroupID: sc.GroupID, RepositoryID: sc.RepositoryID, PoolID: sc.PoolID,
		RepositoryWeight: draft.RepositoryWeight, RepositoryPriority: draft.RepositoryPriority,
		HostBudget: draft.HostBudget, PoolBudget: draft.PoolBudget, NewGroup: draft.NewGroup, Birth: &birth,
		Reason: draft.Reason,
	}
	return enrollment, hostObs, stockObs, recipe, nil
}

func (h *Handler) ReviewActiveScopeEnrollment(ctx context.Context, draft ActiveScopeEnrollmentDraft, lookup ActiveRecipeLookup) (admission.ActiveScopeReview, error) {
	enrollment, _, _, _, err := h.resolveActiveBirthCandidate(ctx, draft, lookup)
	if err != nil {
		return admission.ActiveScopeReview{}, err
	}
	return h.store.ReviewActiveScopeEnrollment(ctx, enrollment)
}

func (h *Handler) EnrollActiveScope(ctx context.Context, env admission.Tier1WriterEnvelope, draft ActiveScopeEnrollmentDraft, review string, lookup ActiveRecipeLookup) (admission.ActiveScopeReceipt, bool, int64, error) {
	if env.Generation != h.fleetPolicyGeneration {
		return admission.ActiveScopeReceipt{}, false, 0, admission.ErrTier1WriterAuthority
	}
	enrollment, hostObs, stockObs, recipe, err := h.resolveActiveBirthCandidate(ctx, draft, lookup)
	if err != nil {
		return admission.ActiveScopeReceipt{}, false, 0, err
	}
	enrollment.Review = review
	return h.store.EnrollActiveScope(ctx, env, enrollment, hostObs, stockObs, recipe.FirstBirth.Policy)
}

func (h *Handler) ReviewActiveScopeDetachment(ctx context.Context, in admission.ActiveScopeDetachment) (admission.ActiveScopeReview, error) {
	if h == nil || h.store == nil || h.fleetPolicyGeneration == 0 {
		return admission.ActiveScopeReview{}, ErrConfiguration
	}
	return h.store.ReviewActiveScopeDetachment(ctx, in)
}

func (h *Handler) DetachActiveScope(ctx context.Context, env admission.Tier1WriterEnvelope, in admission.ActiveScopeDetachment) (admission.ActiveScopeReceipt, bool, int64, error) {
	if h == nil || h.store == nil || env.Generation != h.fleetPolicyGeneration {
		return admission.ActiveScopeReceipt{}, false, 0, admission.ErrTier1WriterAuthority
	}
	return h.store.DetachActiveScope(ctx, env, in)
}
