//go:build linux

package adminview

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

const (
	tier2GroupReviewPath  = "/admin/api/v1/incus-setup/group-stage/review"
	tier2GroupConfirmPath = "/admin/api/v1/incus-setup/group-stage/confirm"
	tier2GroupStatusPath  = "/admin/api/v1/incus-setup/group-stage/status"
)

type tier2DormantGroupReviewer func(context.Context) (admission.Tier2DormantPoolLink, admission.Tier2DormantGroupMembershipRequest, *garmmanagement.Tier2DormantPoolLinker, error)
type tier2DormantGroupReceiptReader func(context.Context) (admission.Tier2DormantGroupMembership, bool, error)

type tier2DormantGroupReview struct {
	input   admission.Tier2DormantGroupMembershipRequest
	token   string
	expires time.Time
	stage   func(context.Context) (admission.Tier2DormantGroupMembership, error)
}

type tier2DormantGroupControl struct {
	dynamicStage bool
	scope        GuidedDormantLinkageScope
	resolve      func(context.Context) (tier2DormantGroupReview, error)
	receipt      tier2DormantGroupReceiptReader
	now          func() time.Time
	mu           sync.Mutex
	pending      tier2DormantGroupReview
}

// ConfigureReviewedTier2DormantGroup is startup-only. The server resolves
// the fixed scope against its exact original durable link and current policy;
// readReceipt must use local durable history, never a current-revision guess
// or any stock call. Neither callback may trust a browser-supplied subject.
func (h *Handler) ConfigureReviewedTier2DormantGroup(scope GuidedDormantLinkageScope, resolve tier2DormantGroupReviewer, readReceipt tier2DormantGroupReceiptReader) error {
	if h == nil || !h.management || !h.guidedOnboarding || (h.garmWrites && h.stockRepositoryHandoff == nil) || h.tier2DormantGroup != nil ||
		!scope.Valid() || resolve == nil || readReceipt == nil {
		return ErrConfiguration
	}
	h.tier2DormantGroup = &tier2DormantGroupControl{
		scope: scope, now: time.Now, receipt: readReceipt,
		resolve: func(ctx context.Context) (tier2DormantGroupReview, error) {
			link, in, linker, err := resolve(ctx)
			if err != nil || ctx.Err() != nil || linker == nil || link.Request != in.Link ||
				link.AuditSequence <= 0 || link.RecordedAt.IsZero() || link.StockObservedAt.IsZero() || !groupStageMatches(scope, in) {
				return tier2DormantGroupReview{}, admission.ErrTier2LinkConflict
			}
			pins, observed, err := linker.ReviewStockObservation(ctx)
			now := time.Now()
			if err != nil || ctx.Err() != nil || pins != link.Request.Stock || !observed.After(link.StockObservedAt) ||
				now.Before(observed) || now.Sub(observed) >= 5*time.Second {
				return tier2DormantGroupReview{}, admission.ErrTier2LinkConflict
			}
			return tier2DormantGroupReview{
				input: in,
				stage: func(call context.Context) (admission.Tier2DormantGroupMembership, error) {
					return linker.StageDormantGroup(call, scope.Actor, in)
				},
			}, nil
		},
	}
	return nil
}

// ConfigureGuidedDormantGroup uses the existing original registration and
// disabled-stage reviewer. The receipt scope comes from protected config or
// an independently verified original stage, never from a browser request.
func (h *Handler) ConfigureGuidedDormantGroup(scope GuidedDormantLinkageScope, storagePool string, exact admission.Tier2DormantGroupScope) error {
	if h == nil || h.store == nil || !scope.Valid() || !admission.ValidConnectionEndpoint(exact.ExpectedEndpoint) ||
		!admission.ValidConnectionProject(storagePool) || exact.Actor != scope.Actor || exact.HostID != scope.HostID ||
		exact.ConnectionID != scope.ConnectionID || exact.GroupID != scope.GroupID || exact.ProviderName != scope.Provider ||
		exact.ExpectedProject != scope.Project || !admission.ValidOnboardingRequestID(exact.RegistrationID) {
		return ErrConfiguration
	}
	journal, ok := h.garm.(*journalledGarm)
	if !ok || journal.writes || journal.stageReview == nil || !journal.repositoryPreactivationEnabled() ||
		exact.StageID != journal.stageReview.RequestID || exact.RepositoryID != journal.stageReview.RepositoryID ||
		exact.PoolID != journal.stageReview.PoolID || exact.ForgeEndpoint != journal.stageReview.ForgeEndpoint {
		return ErrConfiguration
	}
	return h.configureGuidedDormantGroupWithStage(scope, storagePool, false, func(context.Context) (*garmmanagement.RepositoryPreactivationReviewer, admission.Tier2DormantGroupScope, error) {
		return journal.preactivation, exact, nil
	})
}

// ConfigureGuidedDormantGroupFromStage binds an independent inert membership
// workflow to the local original stock-stage receipt. It never infers a pool
// ID from a browser request, current fleet listing, or deployment file edit.
func (h *Handler) ConfigureGuidedDormantGroupFromStage(scope GuidedDormantLinkageScope, endpoint, storagePool, originRequestID string, stager *garmmanagement.ReviewedTier2StockStager) error {
	if stager == nil || !scope.Valid() || !admission.ValidConnectionEndpoint(endpoint) ||
		!admission.ValidConnectionProject(storagePool) || !admission.ValidOnboardingRequestID(originRequestID) {
		return ErrConfiguration
	}
	return h.configureGuidedDormantGroupWithStage(scope, storagePool, true, func(ctx context.Context) (*garmmanagement.RepositoryPreactivationReviewer, admission.Tier2DormantGroupScope, error) {
		reviewer, stage, err := stager.PreactivationForReceipt(ctx)
		if err != nil || reviewer == nil || ctx.Err() != nil || !stage.Valid() {
			return nil, admission.Tier2DormantGroupScope{}, admission.ErrTier2LinkConflict
		}
		return reviewer, admission.Tier2DormantGroupScope{
			Actor: scope.Actor, HostID: scope.HostID, ConnectionID: scope.ConnectionID, GroupID: scope.GroupID,
			RegistrationID: originRequestID, StageID: stage.RequestID, RepositoryID: stage.RepositoryID, PoolID: stage.PoolID,
			ProviderName: scope.Provider, ForgeEndpoint: stage.ForgeEndpoint, ExpectedEndpoint: endpoint, ExpectedProject: scope.Project,
		}, nil
	})
}

type guidedGroupScopeResolver func(context.Context) (*garmmanagement.RepositoryPreactivationReviewer, admission.Tier2DormantGroupScope, error)

func (h *Handler) configureGuidedDormantGroupWithStage(scope GuidedDormantLinkageScope, storagePool string, dynamic bool, stageScope guidedGroupScopeResolver) error {
	if h == nil || h.store == nil || (h.tier2Linkage != nil && h.tier2Linkage.dynamicStage != dynamic) || stageScope == nil {
		return ErrConfiguration
	}
	err := h.ConfigureReviewedTier2DormantGroup(scope, func(ctx context.Context) (admission.Tier2DormantPoolLink, admission.Tier2DormantGroupMembershipRequest, *garmmanagement.Tier2DormantPoolLinker, error) {
		var none admission.Tier2DormantGroupMembershipRequest
		reviewer, exact, err := stageScope(ctx)
		if err != nil || reviewer == nil || ctx.Err() != nil {
			return admission.Tier2DormantPoolLink{}, none, nil, admission.ErrTier2LinkConflict
		}
		link, found, err := h.store.ResolveTier2DormantGroupOriginal(ctx, exact)
		if err != nil || !found {
			return link, none, nil, admission.ErrTier2LinkConflict
		}
		e, err := h.store.ActiveConnectedHostEnrollment(ctx, scope.HostID)
		if err != nil || e.ConnectionID != scope.ConnectionID || e.StoragePool != storagePool {
			return link, none, nil, admission.ErrTier2LinkConflict
		}
		ref := admission.Tier2LinkEnrollmentRef{
			ID: e.ID, HostID: e.HostID, ReviewID: e.ReviewID, ReviewRevision: e.ReviewRevision,
			ConnectionID: e.ConnectionID, ConnectionRevision: e.ConnectionRevision,
			OriginSHA256: e.OriginSHA256, ScopeSHA256: e.ScopeSHA256, DaemonSPKISHA256: e.DaemonSPKISHA256,
		}
		c, err := h.store.Connection(ctx, e.ConnectionID)
		if err != nil || ref != link.Request.Enrollment || c.State != "approved" || c.CredentialRef != scope.CredentialRef ||
			c.Endpoint != exact.ExpectedEndpoint || c.Project != scope.Project || c.Revision != e.ConnectionRevision {
			return link, none, nil, admission.ErrTier2LinkConflict
		}
		state, err := h.store.ReadBrokerGrantState(ctx)
		if err != nil || state.Config.Hosts[scope.HostID].Mode != "disabled" {
			return link, none, nil, admission.ErrTier2LinkConflict
		}
		check := link.Request
		check.GroupPolicyRevision = state.Policy.Revision
		if _, err := h.store.CheckTier2DormantPoolLinkReview(ctx, check, scope.Project); err != nil {
			return link, none, nil, err
		}
		linker, err := garmmanagement.NewTier2DormantPoolLinker(h.store, reviewer, admission.LookupTier2LinkEnrollment, ref, scope.Provider)
		return link, admission.Tier2DormantGroupMembershipRequest{Link: link.Request, ExpectedProject: scope.Project, ExpectedGroupRevision: state.Policy.Revision}, linker, err
	}, func(ctx context.Context) (admission.Tier2DormantGroupMembership, bool, error) {
		// Dynamic scope resolution is a local immutable receipt read. Do not
		// call the returned reviewer here: historical status never reads stock.
		_, exact, err := stageScope(ctx)
		if err != nil || ctx.Err() != nil {
			return admission.Tier2DormantGroupMembership{}, false, admission.ErrTier2LinkConflict
		}
		return h.store.ResolveTier2DormantGroupHistory(ctx, exact)
	})
	if err == nil {
		h.tier2DormantGroup.dynamicStage = dynamic
	}
	return err
}

func groupStageMatches(scope GuidedDormantLinkageScope, in admission.Tier2DormantGroupMembershipRequest) bool {
	l := in.Link
	return in.ExpectedProject == scope.Project && in.ExpectedGroupRevision >= 0 &&
		l.Actor == scope.Actor && l.GroupID == scope.GroupID && l.Enrollment.HostID == scope.HostID &&
		l.Enrollment.ConnectionID == scope.ConnectionID && l.Stock.ProviderName == scope.Provider &&
		admission.ValidOnboardingRequestID(l.RequestID) && validTier2LinkEnrollment(l.Enrollment) &&
		admission.ValidOnboardingRequestID(l.Stock.RepositoryID) && admission.ValidOnboardingRequestID(l.Stock.PoolID)
}

type groupStageView struct {
	Target            string `json:"target"`
	Host              string `json:"host_id"`
	Repository        string `json:"repository"`
	Provider          string `json:"provider"`
	Pool              string `json:"pool"`
	Group             string `json:"group"`
	GroupRevision     int64  `json:"group_policy_revision"`
	Status            string `json:"status"`
	ActivationAllowed bool   `json:"activation_allowed"`
}

func groupStageResponse(s *tier2DormantGroupControl, in admission.Tier2DormantGroupMembershipRequest, status string) groupStageView {
	l := in.Link
	return groupStageView{s.scope.TargetID, l.Enrollment.HostID, l.Stock.RepositoryID, l.Stock.ProviderName, l.Stock.PoolID,
		l.GroupID, in.ExpectedGroupRevision, status, false}
}

func (h *Handler) serveReviewedTier2DormantGroup(w http.ResponseWriter, r *http.Request) {
	s := h.tier2DormantGroup
	if s == nil || !h.management || !h.guidedOnboarding || (h.garmWrites && h.stockRepositoryHandoff == nil) {
		tier2LinkError(w, 404, "unavailable")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		tier2LinkError(w, 405, "post_required")
		return
	}
	if !adminAuthenticated(r, h.writeHash) || r.Header.Get("Origin") == "" || !sameOrigin(r) {
		tier2LinkError(w, 403, "denied")
		return
	}
	ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || ct != "application/json" || len(r.Header.Values("Content-Type")) != 1 || r.Body == nil ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.EscapedPath() != r.URL.Path {
		tier2LinkError(w, 400, "invalid_request")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	var exact map[string]json.RawMessage
	var in tier2LinkInput
	confirm := r.URL.Path == tier2GroupConfirmPath
	if err != nil || !uniqueJSON(body) || json.Unmarshal(body, &exact) != nil || json.Unmarshal(body, &in) != nil ||
		exact["target"] == nil || !admission.ValidOnboardingProfileID(in.Target) ||
		(!confirm && len(exact) != 1) ||
		(confirm && (len(exact) != 3 || exact["review_token"] == nil || exact["confirm"] == nil || !in.Confirm || !tier2LinkDigest(in.Token))) {
		tier2LinkError(w, 400, "invalid_request")
		return
	}
	if s.scope.TargetID != in.Target {
		tier2LinkError(w, 404, "unavailable")
		return
	}
	if !s.mu.TryLock() {
		tier2LinkError(w, 409, "operation_in_progress")
		return
	}
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), tier2LinkageOperation)
	defer cancel()
	switch r.URL.Path {
	case tier2GroupStatusPath:
		p, found, err := s.receipt(ctx)
		if err != nil || ctx.Err() != nil || !found || !groupStageMatches(s.scope, p.Request) || p.AuditSequence <= 0 || p.RecordedAt.IsZero() {
			tier2LinkError(w, 409, "no_verified_group_receipt_hold")
			return
		}
		tier2LinkRespond(w, 200, groupStageResponse(s, p.Request, "historical_inactive_group_stage"))
	case tier2GroupReviewPath:
		s.pending = tier2DormantGroupReview{}
		p, err := s.resolve(ctx)
		if err != nil || ctx.Err() != nil || p.stage == nil || !groupStageMatches(s.scope, p.input) {
			tier2LinkError(w, 409, "exact_group_review_unavailable")
			return
		}
		var entropy [32]byte
		if _, err := rand.Read(entropy[:]); err != nil {
			tier2LinkError(w, 503, "exact_group_review_unavailable")
			return
		}
		p.token, p.expires = hex.EncodeToString(entropy[:]), s.now().Add(tier2LinkageTTL)
		s.pending = p
		tier2LinkRespond(w, 200, struct {
			groupStageView
			ReviewToken string    `json:"review_token"`
			ExpiresAt   time.Time `json:"expires_at"`
		}{groupStageResponse(s, p.input, "reviewed_inactive_group_only"), p.token, p.expires.UTC()})
	case tier2GroupConfirmPath:
		p := s.pending
		if p.stage == nil || !s.now().Before(p.expires) || !tier2LinkMatches(in.Token, p.token) {
			tier2LinkError(w, 409, "fresh_exact_review_required_or_read_status")
			return
		}
		ctx, stop := context.WithDeadline(ctx, p.expires)
		defer stop()
		if ctx.Err() != nil {
			tier2LinkError(w, 409, "fresh_exact_review_required_or_read_status")
			return
		}
		s.pending = tier2DormantGroupReview{}
		out, err := p.stage(ctx)
		if err != nil || ctx.Err() != nil || out.Request != p.input || out.AuditSequence <= 0 || out.RecordedAt.IsZero() {
			tier2LinkError(w, 409, "no_verified_group_receipt_hold")
			return
		}
		tier2LinkRespond(w, 200, groupStageResponse(s, out.Request, "historical_inactive_group_stage"))
	default:
		tier2LinkError(w, 404, "unavailable")
	}
}
