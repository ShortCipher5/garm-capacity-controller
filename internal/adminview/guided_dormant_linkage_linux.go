//go:build linux

package adminview

import (
	"context"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

// GuidedDormantLinkageScope is a private, startup-owned mapping from a reviewed
// Incus connection to the provider in the existing fixed GARM stage reviewer.
// Actor identifies the configured management credential, not a claimed browser user.
type GuidedDormantLinkageScope struct {
	TargetID      string `json:"target_id"`
	HostID        string `json:"host_id"`
	ConnectionID  string `json:"connection_id"`
	CredentialRef string `json:"credential_ref"`
	Project       string `json:"project"`
	Provider      string `json:"provider"`
	Actor         string `json:"management_actor"`
	GroupID       string `json:"group_id"`
	GroupRevision int64  `json:"group_revision"`
}

func (s GuidedDormantLinkageScope) Valid() bool {
	return admission.ValidOnboardingProfileID(s.TargetID) && admission.ValidOnboardingProfileID(s.HostID) &&
		admission.ValidOnboardingProfileID(s.ConnectionID) && admission.ValidOnboardingProfileID(s.CredentialRef) &&
		admission.ValidConnectionProject(s.Project) && tier2LinkLabel(s.Provider) && tier2LinkLabel(s.Actor) &&
		admission.ValidOnboardingRequestID(s.GroupID) && s.GroupID != "00000000-0000-0000-0000-000000000000" && s.GroupRevision >= 0
}

func (h *Handler) ConfigureGuidedDormantLinkage(scope GuidedDormantLinkageScope, endpoint, storagePool string) error {
	if h == nil || !h.guidedOnboarding || !h.management || h.tier2Linkage != nil || !scope.Valid() ||
		!admission.ValidConnectionEndpoint(endpoint) || !admission.ValidConnectionProject(storagePool) {
		return ErrConfiguration
	}
	journal, ok := h.garm.(*journalledGarm)
	if !ok || journal.writes || journal.stageReview == nil || !journal.repositoryPreactivationEnabled() {
		return ErrConfiguration
	}
	stage := *journal.stageReview
	authorize := func(r *http.Request) (string, bool) {
		return scope.Actor, h.management && adminAuthenticated(r, h.writeHash) && sameOrigin(r)
	}
	resolve := func(ctx context.Context) (admission.Tier2LinkEnrollmentRef, *garmmanagement.Tier2DormantPoolLinker, tier2LinkGroupState, error) {
		var empty admission.Tier2LinkEnrollmentRef
		e, err := h.store.ActiveConnectedHostEnrollment(ctx, scope.HostID)
		if err != nil || e.ConnectionID != scope.ConnectionID || e.StoragePool != storagePool {
			return empty, nil, "", admission.ErrTier2LinkManual
		}
		c, err := h.store.Connection(ctx, e.ConnectionID)
		if err != nil || c.State != "approved" || c.Project != scope.Project || c.Endpoint != endpoint ||
			c.CredentialRef != scope.CredentialRef || c.Revision != e.ConnectionRevision {
			return empty, nil, "", admission.ErrTier2LinkConflict
		}
		ref := admission.Tier2LinkEnrollmentRef{
			ID: e.ID, HostID: e.HostID, ReviewID: e.ReviewID, ReviewRevision: e.ReviewRevision,
			ConnectionID: e.ConnectionID, ConnectionRevision: e.ConnectionRevision,
			OriginSHA256: e.OriginSHA256, ScopeSHA256: e.ScopeSHA256, DaemonSPKISHA256: e.DaemonSPKISHA256,
		}
		review := admission.Tier2DormantPoolLinkRequest{
			Enrollment: ref, GroupID: scope.GroupID, GroupPolicyRevision: scope.GroupRevision,
			Stock: admission.Tier2LinkStockPins{RepositoryID: stage.RepositoryID, PoolID: stage.PoolID},
		}
		needsPolicyReview, err := h.store.CheckTier2DormantPoolLinkReview(ctx, review, scope.Project)
		if err != nil {
			return empty, nil, "", err
		}
		groupState := tier2LinkGroupPresent
		if needsPolicyReview {
			groupState = tier2LinkGroupPolicyRequired
		}
		linker, err := garmmanagement.NewTier2DormantPoolLinker(h.store, journal.preactivation,
			admission.LookupTier2LinkEnrollment, ref, scope.Provider)
		if err != nil {
			return empty, nil, "", err
		}
		return ref, linker, groupState, nil
	}
	linkage, err := NewTier2DormantLinkage([]Tier2DormantLinkageTarget{{
		ID: scope.TargetID, HostID: scope.HostID, ConnectionID: scope.ConnectionID, Endpoint: endpoint,
		Project: scope.Project, Provider: scope.Provider, Actor: scope.Actor,
		GroupID: scope.GroupID, GroupRevision: scope.GroupRevision, ResolveReview: resolve,
	}}, authorize)
	if err != nil {
		return err
	}
	h.tier2Linkage = linkage
	h.tier2LinkageTarget = scope.TargetID
	return nil
}

func (h *Handler) serveGuidedDormantLinkage(w http.ResponseWriter, r *http.Request, confirm bool) {
	if h.tier2Linkage == nil {
		http.NotFound(w, r)
		return
	}
	if confirm {
		h.tier2Linkage.Confirm(w, r)
		return
	}
	h.tier2Linkage.Review(w, r)
}
