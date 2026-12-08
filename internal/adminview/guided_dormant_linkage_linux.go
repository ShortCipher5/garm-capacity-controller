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

type guidedStageReceiptResolver func(context.Context) (*garmmanagement.RepositoryPreactivationReviewer, garmmanagement.DisabledPoolStageScope, error)

func (h *Handler) ConfigureGuidedDormantLinkage(scope GuidedDormantLinkageScope, endpoint, storagePool string, original ...string) error {
	if h == nil || len(original) > 1 || (len(original) == 1 && !admission.ValidOnboardingRequestID(original[0])) {
		return ErrConfiguration
	}
	originRequestID := ""
	if len(original) == 1 {
		originRequestID = original[0]
	}
	journal, ok := h.garm.(*journalledGarm)
	if !ok || journal.writes || journal.stageReview == nil || !journal.repositoryPreactivationEnabled() {
		return ErrConfiguration
	}
	stage := *journal.stageReview
	return h.configureGuidedDormantLinkage(scope, endpoint, storagePool, originRequestID, false, func(context.Context) (*garmmanagement.RepositoryPreactivationReviewer, garmmanagement.DisabledPoolStageScope, error) {
		return journal.preactivation, stage, nil
	})
}

// ConfigureGuidedDormantLinkageFromStage resolves only the independently
// journaled original stage receipt. It needs no preconfigured pool UUID or
// static pool reviewer; each operation still observes the current stock pool.
func (h *Handler) ConfigureGuidedDormantLinkageFromStage(scope GuidedDormantLinkageScope, endpoint, storagePool, originRequestID string, stager *garmmanagement.ReviewedTier2StockStager) error {
	if stager == nil || !admission.ValidOnboardingRequestID(originRequestID) {
		return ErrConfiguration
	}
	return h.configureGuidedDormantLinkage(scope, endpoint, storagePool, originRequestID, true, stager.PreactivationForReceipt)
}

func (h *Handler) configureGuidedDormantLinkage(scope GuidedDormantLinkageScope, endpoint, storagePool, originRequestID string, dynamic bool, stageReceipt guidedStageReceiptResolver) error {
	if h == nil || h.store == nil || !h.guidedOnboarding || !h.management || (h.garmWrites && (!dynamic || h.stockRepositoryHandoff == nil)) ||
		h.tier2Linkage != nil || (h.tier2DormantGroup != nil && h.tier2DormantGroup.dynamicStage != dynamic) || !scope.Valid() ||
		!admission.ValidConnectionEndpoint(endpoint) || !admission.ValidConnectionProject(storagePool) || stageReceipt == nil {
		return ErrConfiguration
	}
	authorize := func(r *http.Request) (string, bool) {
		return scope.Actor, h.management && adminAuthenticated(r, h.writeHash) && (!dynamic || r.Header.Get("Origin") != "") && sameOrigin(r)
	}
	resolve := func(ctx context.Context) (admission.Tier2LinkEnrollmentRef, *garmmanagement.Tier2DormantPoolLinker, tier2LinkGroupState, int64, error) {
		var empty admission.Tier2LinkEnrollmentRef
		e, err := h.store.ActiveConnectedHostEnrollment(ctx, scope.HostID)
		if err != nil || e.ConnectionID != scope.ConnectionID || e.StoragePool != storagePool {
			return empty, nil, "", 0, admission.ErrTier2LinkManual
		}
		c, err := h.store.Connection(ctx, e.ConnectionID)
		if err != nil || c.State != "approved" || c.Project != scope.Project || c.Endpoint != endpoint ||
			c.CredentialRef != scope.CredentialRef || c.Revision != e.ConnectionRevision {
			return empty, nil, "", 0, admission.ErrTier2LinkConflict
		}
		ref := admission.Tier2LinkEnrollmentRef{
			ID: e.ID, HostID: e.HostID, ReviewID: e.ReviewID, ReviewRevision: e.ReviewRevision,
			ConnectionID: e.ConnectionID, ConnectionRevision: e.ConnectionRevision,
			OriginSHA256: e.OriginSHA256, ScopeSHA256: e.ScopeSHA256, DaemonSPKISHA256: e.DaemonSPKISHA256,
		}
		reviewer, stage, err := stageReceipt(ctx)
		if err != nil || reviewer == nil || ctx.Err() != nil || !stage.Valid() {
			return empty, nil, "", 0, admission.ErrTier2LinkManual
		}
		revision := scope.GroupRevision
		if dynamic {
			state, err := h.store.ReadBrokerGrantState(ctx)
			if err != nil || state.Config.Hosts[scope.HostID].Mode != "disabled" {
				return empty, nil, "", 0, admission.ErrTier2LinkConflict
			}
			revision = state.Policy.Revision
		}
		review := admission.Tier2DormantPoolLinkRequest{
			Enrollment: ref, GroupID: scope.GroupID, GroupPolicyRevision: revision,
			Stock: admission.Tier2LinkStockPins{RepositoryID: stage.RepositoryID, PoolID: stage.PoolID},
		}
		needsPolicyReview, err := h.store.CheckTier2DormantPoolLinkReview(ctx, review, scope.Project)
		if err != nil {
			return empty, nil, "", 0, err
		}
		groupState := tier2LinkGroupPresent
		if needsPolicyReview {
			groupState = tier2LinkGroupPolicyRequired
		}
		linker, err := garmmanagement.NewTier2DormantPoolLinker(h.store, reviewer,
			admission.LookupTier2LinkEnrollment, ref, scope.Provider)
		if err != nil {
			return empty, nil, "", 0, err
		}
		return ref, linker, groupState, revision, nil
	}
	linkage, err := NewTier2DormantLinkage([]Tier2DormantLinkageTarget{{
		ID: scope.TargetID, HostID: scope.HostID, ConnectionID: scope.ConnectionID, Endpoint: endpoint,
		Project: scope.Project, Provider: scope.Provider, Actor: scope.Actor,
		GroupID: scope.GroupID, GroupRevision: scope.GroupRevision, ResolveReview: resolve,
	}}, authorize)
	if err != nil {
		return err
	}
	linkage.dynamicStage = dynamic
	if originRequestID != "" {
		linkage.history = func(ctx context.Context) (admission.Tier2DormantPoolLink, bool, error) {
			// Dynamic resolver uses only the original local stage receipt.
			// Never call the reviewer or contact stock for historical status.
			_, stage, err := stageReceipt(ctx)
			if err != nil || ctx.Err() != nil || !stage.Valid() {
				return admission.Tier2DormantPoolLink{}, false, admission.ErrTier2LinkConflict
			}
			return h.store.ResolveTier2DormantGroupOriginal(ctx, admission.Tier2DormantGroupScope{
				Actor: scope.Actor, HostID: scope.HostID, ConnectionID: scope.ConnectionID, GroupID: scope.GroupID,
				RegistrationID: originRequestID, StageID: stage.RequestID, RepositoryID: stage.RepositoryID, PoolID: stage.PoolID,
				ProviderName: scope.Provider, ForgeEndpoint: stage.ForgeEndpoint, ExpectedEndpoint: endpoint, ExpectedProject: scope.Project,
			})
		}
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
	if r.URL.Path == tier2LinkStatusPath {
		h.tier2Linkage.Status(w, r)
		return
	}
	if confirm {
		h.tier2Linkage.Confirm(w, r)
		return
	}
	h.tier2Linkage.Review(w, r)
}
