package adminview

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

// BridgeSetupBackend is private, commissioned exact-target authority. The
// client supplies neither connection information nor signed material.
type BridgeSetupBackend interface {
	TargetID() string
	Binding() string
	Inspect(context.Context, incussetup.Target, incussetup.BridgeDependencyReview, time.Time) (BridgeSetupReview, error)
	Receipt(context.Context, incussetup.BridgePrerequisiteApplyApproval) (incussetup.BridgePrerequisiteApplyResult, error)
}

type BridgeSetupReview struct {
	Plan          incussetup.BridgeDependencyPlan
	EffectSummary *incussetup.BridgeArchiveEffectSummary
	Refusal       *incussetup.BridgeEffectPlanRefusal
	Approve       func(string, time.Time) (incussetup.BridgePrerequisiteApplyApproval, error)
	Dispatch      func(context.Context, incussetup.BridgePrerequisiteApplyApproval) (incussetup.BridgePrerequisiteApplyResult, error)
}

type bridgeSetupPlanView struct {
	Digest        string                                 `json:"digest"`
	Package       string                                 `json:"package"`
	Version       string                                 `json:"version"`
	Architecture  string                                 `json:"architecture"`
	TargetID      string                                 `json:"target_id"`
	Expires       time.Time                              `json:"expires_at"`
	EffectSummary *incussetup.BridgeArchiveEffectSummary `json:"effect_summary,omitempty"`
}

func bridgeSetupPlanSummary(plan incussetup.BridgeDependencyPlan, id string, now time.Time) (bridgeSetupPlanView, bool) {
	var doc struct {
		Target   struct{ ID string }
		Packages []struct{ Name, Version, Architecture string }
		Expires  time.Time `json:"expires_at"`
	}
	if !plan.Current(now) || json.Unmarshal([]byte(plan.CanonicalJSON()), &doc) != nil ||
		doc.Target.ID != id || len(doc.Packages) != 1 || !now.Before(doc.Expires) {
		return bridgeSetupPlanView{}, false
	}
	pkg := doc.Packages[0]
	return bridgeSetupPlanView{Digest: plan.ReviewDigest(), Package: pkg.Name, Version: pkg.Version, Architecture: pkg.Architecture, TargetID: id, Expires: doc.Expires}, true
}

func (h *Handler) serveBridgeSetup(w http.ResponseWriter, r *http.Request, s *setupHandler, t IncusSetupTarget, id, action, digest string, confirm bool, fail func(int, string)) {
	b := t.Bridge
	if b == nil {
		fail(404, "Reviewed package installation is not configured for this target")
		return
	}
	if (action == "bridge_apply") != (confirm && digest != "") || (action != "bridge_apply" && (confirm || digest != "")) {
		fail(400, "Invalid reviewed package request")
		return
	}
	s.mu.Lock()
	if s.closed || s.running[id] {
		s.mu.Unlock()
		fail(409, "Target busy or unavailable")
		return
	}
	review := s.bridgeReviews[id]
	if action != "bridge_receipt" {
		delete(s.bridgeReviews, id)
		delete(s.reviews, id)
	}
	s.running[id] = true
	s.wg.Add(1)
	s.mu.Unlock()
	release := func() { s.mu.Lock(); delete(s.running, id); s.mu.Unlock(); s.wg.Done() }
	async := false
	defer func() {
		if !async {
			release()
		}
	}()
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()

	switch action {
	case "bridge_review":
		_, held, err := h.store.IncusSetupStatus(ctx, id)
		if err != nil || held {
			fail(409, "The existing host installation status must be resolved before package approval")
			return
		}
		if _, err = h.store.PendingPrerequisiteAttempt(ctx, id, b.Binding()); !errors.Is(err, admission.ErrPrerequisiteNotFound) {
			fail(409, "A package operation is unresolved or the package journal is unavailable")
			return
		}
		report, dependency, err := t.Inspect(ctx)
		if err != nil || report.State != "pristine_missing_dnsmasq" {
			fail(409, "Fresh authenticated inspection did not establish an eligible package change")
			return
		}
		review, err = b.Inspect(ctx, t.Target, dependency, time.Now())
		if err == nil && ctx.Err() == nil && review.Refusal != nil {
			w.WriteHeader(http.StatusConflict)
			refusalPayload := map[string]any{"code": string(review.Refusal.Code)}
			if review.EffectSummary != nil {
				refusalPayload["effect_summary"] = review.EffectSummary
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"target_id":      id,
				"error":          "Reviewed package archive refused before effect; no changes started",
				"bridge_refusal": refusalPayload,
			})
			return
		}
		view, ok := bridgeSetupPlanSummary(review.Plan, id, time.Now())
		if err != nil || ctx.Err() != nil || !ok || review.Approve == nil || review.Dispatch == nil {
			fail(409, "Exact signed package evidence could not be verified; no changes started")
			return
		}
		view.EffectSummary = review.EffectSummary
		s.mu.Lock()
		s.bridgeReviews[id] = review
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"target_id": id, "bridge_plan": view})
	case "bridge_apply":
		now := time.Now()
		if !review.Plan.Current(now) || digest != review.Plan.ReviewDigest() || review.Approve == nil || review.Dispatch == nil {
			fail(409, "Review and confirm the exact fresh package plan")
			return
		}
		var attemptBytes [32]byte
		if _, err := rand.Read(attemptBytes[:]); err != nil {
			fail(503, "Could not reserve a package attempt; no changes started")
			return
		}
		attemptID := hex.EncodeToString(attemptBytes[:])
		// Produce the exact bytes privately; no signed request leaves this
		// process unless the new journal intent has committed successfully.
		approval, err := review.Approve(attemptID, now)
		if err != nil || approval.Statement.AttemptSHA256 != attemptID || approval.Statement.PlanSHA256 != digest {
			fail(409, "Exact package approval could not be issued; no changes started")
			return
		}
		raw, err := json.Marshal(approval)
		if err != nil {
			fail(503, "Could not encode journal intent; no changes started")
			return
		}
		attempt, created, err := h.store.BeginPrerequisiteAttempt(ctx, id, b.Binding(), attemptID, raw)
		if err != nil || !created {
			fail(409, "Could not commit a new exact package intent; no dispatch was started")
			return
		}
		async = true
		go func() {
			defer release()
			ctx, cancel := context.WithTimeout(s.ctx, 5*time.Minute)
			defer cancel()
			result, err := review.Dispatch(ctx, approval)
			if err == nil {
				_ = h.finishBridgeSetup(ctx, attempt.Ref, approval, result)
			}
		}()
		bridgeSetupReply(w, http.StatusAccepted, id, "pending", "")
	case "bridge_receipt":
		attempt, err := h.store.LatestPrerequisiteAttempt(ctx, id, b.Binding())
		if errors.Is(err, admission.ErrPrerequisiteNotFound) {
			fail(404, "No recorded package operation for this exact target")
			return
		}
		if err != nil {
			bridgeSetupReply(w, http.StatusConflict, id, "pending", "")
			return
		}
		var approval incussetup.BridgePrerequisiteApplyApproval
		if json.Unmarshal(attempt.Approval, &approval) != nil {
			bridgeSetupReply(w, http.StatusConflict, id, "pending", "")
			return
		}
		var result incussetup.BridgePrerequisiteApplyResult
		if attempt.Status == admission.PrerequisiteVerifiedApplied {
			err = json.Unmarshal(attempt.VerifiedResult, &result)
		} else {
			result, err = b.Receipt(ctx, approval)
			if err == nil {
				err = h.finishBridgeSetup(ctx, attempt.Ref, approval, result)
			}
		}
		if err != nil || !bridgeSetupExactResult(approval, result) {
			bridgeSetupReply(w, http.StatusConflict, id, "pending", "")
			return
		}
		bridgeSetupReply(w, http.StatusOK, id, string(result.State), result.AfterStatusSHA256)
	}
}

func bridgeSetupExactResult(approval incussetup.BridgePrerequisiteApplyApproval, result incussetup.BridgePrerequisiteApplyResult) bool {
	isDigest := func(raw string) bool {
		parsed, err := hex.DecodeString(raw)
		return err == nil && len(parsed) == 32 && hex.EncodeToString(parsed) == raw
	}
	s := approval.Statement
	return result.State == incussetup.BridgeApplyVerifiedFiniteClosure &&
		isDigest(s.AttemptSHA256) && isDigest(s.PlanSHA256) && result.AttemptSHA256 == s.AttemptSHA256 &&
		result.PlanSHA256 == s.PlanSHA256 && isDigest(result.AfterStatusSHA256) &&
		result.AfterStatusSHA256 != s.BeforeStatusSHA256 && isDigest(result.ClosureSHA256)
}

func (h *Handler) finishBridgeSetup(ctx context.Context, ref admission.PrerequisiteAttemptRef, approval incussetup.BridgePrerequisiteApplyApproval, result incussetup.BridgePrerequisiteApplyResult) error {
	if !bridgeSetupExactResult(approval, result) {
		return errors.New("target has not proved verified exact package closure")
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = h.store.FinishPrerequisiteAttempt(ctx, ref, admission.PrerequisiteVerifiedApplied, raw)
	return err
}

func bridgeSetupReply(w http.ResponseWriter, status int, id, state, after string) {
	w.WriteHeader(status)
	result := map[string]string{"status": state}
	if after != "" {
		result["after_status"] = after
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"target_id": id, "bridge_result": result})
}
