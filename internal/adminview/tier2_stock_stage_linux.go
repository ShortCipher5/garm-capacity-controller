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
	tier2StockStageReviewPath  = "/admin/api/v1/incus-setup/stock-stage/review"
	tier2StockStageConfirmPath = "/admin/api/v1/incus-setup/stock-stage/confirm"
	tier2StockStageStatusPath  = "/admin/api/v1/incus-setup/stock-stage/status"
)

type tier2StockStageAttempt struct {
	summary    garmmanagement.Tier2StockStageSummary
	enrollment admission.Tier2LinkEnrollmentRef
	stage      func(context.Context, func(context.Context) error) (garmmanagement.StagedPool, error)
}

type tier2StockStageControl struct {
	target             string
	checkEnrollment    func(context.Context) (admission.Tier2LinkEnrollmentRef, error)
	review             func(context.Context) (tier2StockStageAttempt, error)
	receipt            func(context.Context) (garmmanagement.StagedPool, error)
	observeUnconfirmed func(context.Context) (garmmanagement.StockStageHeldObservation, error)
	now                func() time.Time
	mu                 sync.Mutex
	token              string
	expires            time.Time
	pending            tier2StockStageAttempt
	attempted          bool
}

// ConfigureReviewedTier2StockStaging mounts an independent, one-target
// disabled-pool staging role. No configured repo, provider, spec or operation
// identity may come from the browser; broad GARM writes must stay off.
func (h *Handler) ConfigureReviewedTier2StockStaging(target string, stager *garmmanagement.ReviewedTier2StockStager, checkEnrollment func(context.Context) (admission.Tier2LinkEnrollmentRef, error)) error {
	if h == nil || !h.management || !h.guidedOnboarding || (h.garmWrites && h.stockRepositoryHandoff == nil) || (h.tier2StockStage != nil || len(h.stockScopes) > 0) ||
		!admission.ValidOnboardingProfileID(target) || stager == nil || checkEnrollment == nil {
		return ErrConfiguration
	}
	h.tier2StockStage = newStockStageControl(target, stager, checkEnrollment)
	return nil
}

func newStockStageControl(target string, stager *garmmanagement.ReviewedTier2StockStager, checkEnrollment func(context.Context) (admission.Tier2LinkEnrollmentRef, error)) *tier2StockStageControl {
	return &tier2StockStageControl{
		target: target, checkEnrollment: checkEnrollment, now: time.Now, receipt: stager.Receipt, observeUnconfirmed: stager.ObserveUnconfirmed,
		review: func(ctx context.Context) (tier2StockStageAttempt, error) {
			review, err := stager.Review(ctx)
			if err != nil {
				return tier2StockStageAttempt{}, err
			}
			return tier2StockStageAttempt{summary: review.Summary(), stage: func(call context.Context, guard func(context.Context) error) (garmmanagement.StagedPool, error) {
				return stager.StageWithEnrollmentGuard(call, review, guard)
			}}, nil
		},
	}
}

func tier2StageReceiptValid(p garmmanagement.StagedPool) bool {
	return p.DisabledReadback && !p.ActivationAllowed && p.RouteRequired && !p.RouteInstalled && tier2LinkLabel(p.ProviderName) &&
		admission.ValidOnboardingRequestID(p.RequestID) && admission.ValidOnboardingRequestID(p.RepositoryID) &&
		admission.ValidOnboardingRequestID(p.PoolID) && p.Generation > 0 &&
		tier2LinkDigest(p.SpecFingerprint) && tier2LinkDigest(p.PoolFingerprint)
}

func (s *tier2StockStageControl) writeReceipt(w http.ResponseWriter, p garmmanagement.StagedPool) {
	tier2LinkRespond(w, 200, struct {
		Target     string `json:"target"`
		Repository string `json:"repository"`
		Provider   string `json:"provider"`
		Pool       string `json:"pool"`
		StageID    string `json:"stage_id"`
		Status     string `json:"status"`
	}{s.target, p.RepositoryID, p.ProviderName, p.PoolID, p.RequestID, "historical_disabled_stage"})
}

func (h *Handler) serveReviewedTier2StockStage(w http.ResponseWriter, r *http.Request) {
	s := h.tier2StockStage
	if (s == nil && len(h.stockScopes) == 0) || !h.management || !h.guidedOnboarding || (h.garmWrites && h.stockRepositoryHandoff == nil) {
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
	var in scopedStockInput
	confirm := r.URL.Path == tier2StockStageConfirmPath
	if err != nil || !uniqueJSON(body) || json.Unmarshal(body, &exact) != nil || json.Unmarshal(body, &in) != nil ||
		exact["target"] == nil || !admission.ValidOnboardingProfileID(in.Target) ||
		!stockSelectionValid(exact, in.RepositoryID, len(h.stockScopes) > 0, confirm) ||
		(confirm && (exact["review_token"] == nil || exact["confirm"] == nil || !in.Confirm || !tier2LinkDigest(in.Token))) {
		tier2LinkError(w, 400, "invalid_request")
		return
	}
	if len(h.stockScopes) > 0 {
		s = h.stockScopeForTarget(in.RepositoryID, in.Target).stage
	}
	if s == nil || in.Target != s.target {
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
	case tier2StockStageStatusPath:
		// Never repeat Stage to recover a response. No receipt is not proof
		// that no remote side effect occurred, including after restart.
		p, err := s.receipt(ctx)
		if err != nil || ctx.Err() != nil || !tier2StageReceiptValid(p) || (in.RepositoryID != "" && p.RepositoryID != in.RepositoryID) {
			if s.observeUnconfirmed != nil && ctx.Err() == nil {
				observed, e := s.observeUnconfirmed(ctx)
				now := s.now()
				if e == nil && ctx.Err() == nil && admission.ValidOnboardingRequestID(observed.RequestID) && admission.ValidOnboardingRequestID(observed.PoolID) &&
					admission.ValidOnboardingRequestID(observed.RepositoryID) && (in.RepositoryID == "" || observed.RepositoryID == in.RepositoryID) && tier2LinkLabel(observed.ProviderName) &&
					!now.Before(observed.ObservedAt) && now.Sub(observed.ObservedAt) <= 5*time.Second {
					tier2LinkRespond(w, http.StatusConflict, map[string]any{"target": s.target, "status": "unconfirmed_disabled_pool_observed", "repository": observed.RepositoryID,
						"pool": observed.PoolID, "provider": observed.ProviderName, "stage_id": observed.RequestID, "observed_at": observed.ObservedAt.UTC()})
					return
				}
			}
			tier2LinkError(w, 409, "no_verified_receipt_hold")
			return
		}
		s.writeReceipt(w, p)
	case tier2StockStageReviewPath:
		if s.attempted {
			tier2LinkError(w, 409, "read_status_only")
			return
		}
		// Replacing a review always withdraws its older pending token.
		s.token, s.pending = "", tier2StockStageAttempt{}
		enrolled, err := s.checkEnrollment(ctx)
		if err != nil || ctx.Err() != nil || !validTier2LinkEnrollment(enrolled) {
			tier2LinkError(w, 409, "exact_disabled_enrollment_required")
			return
		}
		p, err := s.review(ctx)
		v := p.summary
		now := s.now()
		if err != nil || ctx.Err() != nil || p.stage == nil || !now.Before(v.ExpiresAt) ||
			(in.RepositoryID != "" && v.RepositoryID != in.RepositoryID) || !tier2LinkLabel(v.ProviderName) || !tier2LinkLabel(v.ForgeEndpoint) || !admission.ValidOnboardingRequestID(v.RepositoryID) ||
			!admission.ValidOnboardingRequestID(v.StageID) || !tier2LinkDigest(v.RepositoryFingerprint) || !tier2LinkDigest(v.SpecFingerprint) {
			tier2LinkError(w, 503, "exact_stage_review_unavailable")
			return
		}
		var entropy [32]byte
		if _, err := rand.Read(entropy[:]); err != nil {
			tier2LinkError(w, 503, "exact_stage_review_unavailable")
			return
		}
		p.enrollment = enrolled
		s.token, s.pending, s.expires = hex.EncodeToString(entropy[:]), p, v.ExpiresAt
		if max := now.Add(tier2LinkageTTL); max.Before(s.expires) {
			s.expires = max
		}
		tier2LinkRespond(w, 200, struct {
			Target                string    `json:"target"`
			ReviewToken           string    `json:"review_token"`
			ExpiresAt             time.Time `json:"expires_at"`
			Repository            string    `json:"repository"`
			Provider              string    `json:"provider"`
			Forge                 string    `json:"forge"`
			StageID               string    `json:"stage_id"`
			RepositoryFingerprint string    `json:"repository_fingerprint"`
			SpecFingerprint       string    `json:"spec_fingerprint"`
			GitHubID              int64     `json:"github_id,omitempty"`
			GitHubOwnerID         int64     `json:"github_owner_id,omitempty"`
			Owner                 string    `json:"owner,omitempty"`
			Name                  string    `json:"name,omitempty"`
			CredentialName        string    `json:"credential_name,omitempty"`
			CredentialID          uint64    `json:"credential_id,omitempty"`
			Status                string    `json:"status"`
		}{s.target, s.token, s.expires.UTC(), v.RepositoryID, v.ProviderName, v.ForgeEndpoint, v.StageID, v.RepositoryFingerprint, v.SpecFingerprint,
			v.GitHubID, v.GitHubOwnerID, v.Owner, v.Name, v.CredentialName, v.CredentialID, "reviewed_disabled_only"})
	case tier2StockStageConfirmPath:
		if s.attempted || s.pending.stage == nil || !s.now().Before(s.expires) || !tier2LinkMatches(in.Token, s.token) {
			tier2LinkError(w, 409, "fresh_exact_review_required_or_read_status")
			return
		}
		pending := s.pending
		ctx, stop := context.WithDeadline(ctx, s.expires)
		defer stop()
		if ctx.Err() != nil {
			tier2LinkError(w, 409, "fresh_exact_review_required_or_read_status")
			return
		}
		guard := func(call context.Context) error {
			enrolled, err := s.checkEnrollment(call)
			if err != nil || call.Err() != nil || enrolled != pending.enrollment {
				return admission.ErrTier2LinkConflict
			}
			return nil
		}
		if guard(ctx) != nil {
			s.token, s.pending = "", tier2StockStageAttempt{}
			tier2LinkError(w, 409, "exact_disabled_enrollment_required")
			return
		}
		// Spend browser intent before possible side effects. Do not reuse
		// it on cancellation, an unavailable result, or a lost response.
		s.attempted = true
		s.token, s.pending = "", tier2StockStageAttempt{}
		p, err := pending.stage(ctx, guard)
		v := pending.summary
		if err != nil || ctx.Err() != nil || !tier2StageReceiptValid(p) || p.RequestID != v.StageID ||
			p.RepositoryID != v.RepositoryID || p.ProviderName != v.ProviderName || p.SpecFingerprint != v.SpecFingerprint {
			tier2LinkError(w, 409, "no_verified_receipt_hold")
			return
		}
		s.writeReceipt(w, p)
	default:
		tier2LinkError(w, 404, "unavailable")
	}
}
