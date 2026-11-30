package adminview

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

const stockRepoEnrollmentPath = "/admin/api/v1/repository-enrollment"

// While the upstream authority holds the route stable, re-observe the disabled
// pool under the management lock. Keep the journal lock through ledger commit.
type confirmedRepositoryFence struct {
	admission.RepositoryPoolFence
	reader stockBudgetReader
}

func (f confirmedRepositoryFence) WithQualifiedPool(ctx context.Context, t admission.RepositoryPoolTarget, use func(admission.RepositoryPoolHandoff) error) error {
	return f.RepositoryPoolFence.WithQualifiedPool(ctx, t, func(q admission.RepositoryPoolHandoff) error {
		if q.Target != t {
			return admission.ErrRepositoryFence
		}
		return f.reader.WithReviewedStockBudget(ctx, t.GitHubID, t.Recipe, func(fresh admission.RepositoryPoolTarget) error {
			if fresh != t {
				return admission.ErrRepositoryFence
			}
			return use(q)
		})
	})
}

type stockBudgetReader interface {
	WithReviewedStockBudget(context.Context, int64, string, func(admission.RepositoryPoolTarget) error) error
}

func (j *journalledGarm) WithReviewedStockBudget(ctx context.Context, id int64, rev string, fn func(admission.RepositoryPoolTarget) error) error {
	return j.manager.WithReviewedStockBudget(ctx, id, rev, fn)
}

// SetRepositoryPoolFence accepts only a startup adapter, never configuration
// flags or browser evidence. There is no installed adapter in this release.
func (h *Handler) SetRepositoryPoolFence(f admission.RepositoryPoolFence) error {
	if f == nil || h.repositoryFence != nil {
		return ErrConfiguration
	}
	h.repositoryFence = f
	return nil
}

type stockRepoEnrollment interface {
	StockRepositoryEnrollmentEnabled() bool
	ReviewStockRepository(context.Context, int64) (garmmanagement.StockRepositoryReview, error)
	ConfirmStockRepository(context.Context, int64, string, bool) (garmmanagement.RepositoryEnrollment, error)
	StageStockRepositoryPool(context.Context, int64, string, bool) (garmmanagement.StockRepositoryPoolProof, error)
	RecordStockRepositoryBudget(context.Context, garmmanagement.StockRepositoryPoolProof, int64) error
	RecordStockRepositoryPoolEnable(context.Context, garmmanagement.StockRepositoryPoolProof, string, int64) (garmmanagement.Intent, error)
}

func (j *journalledGarm) StockRepositoryEnrollmentEnabled() bool {
	return j.writes && j.manager.StockRepositoryEnrollmentEnabled()
}
func (j *journalledGarm) ReviewStockRepository(ctx context.Context, id int64) (garmmanagement.StockRepositoryReview, error) {
	return j.manager.ReviewStockRepository(ctx, id)
}
func (j *journalledGarm) ConfirmStockRepository(ctx context.Context, id int64, rev string, recover bool) (garmmanagement.RepositoryEnrollment, error) {
	return j.manager.ConfirmStockRepository(ctx, id, rev, recover)
}

func (j *journalledGarm) StageStockRepositoryPool(ctx context.Context, id int64, rev string, observe bool) (garmmanagement.StockRepositoryPoolProof, error) {
	return j.manager.StageStockRepositoryPool(ctx, id, rev, observe)
}

func (j *journalledGarm) RecordStockRepositoryBudget(ctx context.Context, pool garmmanagement.StockRepositoryPoolProof, rev int64) error {
	return j.manager.RecordStockRepositoryBudget(ctx, pool, rev)
}

func (j *journalledGarm) RecordStockRepositoryPoolEnable(ctx context.Context, pool garmmanagement.StockRepositoryPoolProof, membership string, policyRevision int64) (garmmanagement.Intent, error) {
	return j.manager.RecordStockRepositoryPoolEnable(ctx, pool, membership, policyRevision)
}

func (h *Handler) repositoryEnrollment() stockRepoEnrollment {
	s, ok := h.garm.(stockRepoEnrollment)
	if !ok || !h.management || !h.garmWrites || !s.StockRepositoryEnrollmentEnabled() {
		return nil
	}
	return s
}

func (h *Handler) serveStockRepositoryEnrollment(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fail := func(status int, msg string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	s := h.repositoryEnrollment()
	if s == nil {
		fail(http.StatusNotFound, "stock repository onboarding unavailable")
		return
	}
	if !h.profileWriteAuthenticated(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(http.StatusMethodNotAllowed, "POST required")
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" {
		fail(http.StatusUnsupportedMediaType, "JSON required")
		return
	}
	payload, e := io.ReadAll(io.LimitReader(r.Body, 2049))
	if e != nil || len(payload) > 2048 || r.URL.RawQuery != "" || !uniqueJSON(payload) {
		fail(http.StatusBadRequest, "invalid repository request")
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(payload, &fields) != nil || fields == nil {
		fail(http.StatusBadRequest, "invalid repository request")
		return
	}
	for key := range fields {
		switch key {
		case "action", "github_id", "revision", "budget_policy_revision", "promotion_revision":
		default:
			fail(http.StatusBadRequest, "invalid repository request")
			return
		}
	}
	var in struct {
		Promotion      string `json:"promotion_revision,omitempty"`
		Action         string `json:"action"`
		ID             string `json:"github_id"`
		Revision       string `json:"revision,omitempty"`
		PolicyRevision *int64 `json:"budget_policy_revision,omitempty"`
	}
	d := json.NewDecoder(strings.NewReader(string(payload)))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
		fail(http.StatusBadRequest, "invalid repository request")
		return
	}
	id, e := strconv.ParseInt(in.ID, 10, 64)
	if e != nil || id < 1 || strconv.FormatInt(id, 10) != in.ID {
		fail(http.StatusBadRequest, "invalid immutable repository ID")
		return
	}
	// Several bounded stock and GitHub reads can exceed the generic admin
	// timeout. Only an authenticated, bounded request gets this deadline.
	deadline := time.Now().Add(45 * time.Second)
	_ = http.NewResponseController(w).SetWriteDeadline(deadline)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	_, hasPromotion := fields["promotion_revision"]
	if hasPromotion != (in.Action == "promote") {
		fail(400, "unexpected promotion revision")
		return
	}
	if in.Action == "inspect_stage" || in.Action == "review_promotion" || in.Action == "promote" {
		hash, e := hex.DecodeString(in.Revision)
		ticket, te := hex.DecodeString(in.Promotion)
		if e != nil || len(hash) != 32 || hex.EncodeToString(hash) != in.Revision || in.PolicyRevision != nil || (in.Action == "promote" && (te != nil || len(ticket) != 32 || hex.EncodeToString(ticket) != in.Promotion)) {
			fail(400, "fresh enrollment and promotion review required")
			return
		}
		b, ok := s.(stockBudgetReader)
		if !ok || (in.Action != "inspect_stage" && h.repositoryFence == nil) {
			fail(409, "shared admission is not qualified; the pool remains disabled")
			return
		}
		var plan admission.RepositoryPoolPromotion
		var target admission.RepositoryPoolTarget
		var enableIntent map[string]any
		err := b.WithReviewedStockBudget(ctx, id, in.Revision, func(t admission.RepositoryPoolTarget) error {
			if t.GitHubID != id || t.Recipe != in.Revision {
				return admission.ErrRepositoryFence
			}
			target = t
			return nil
		})
		if err == nil && target.GitHubID == id && in.Action == "inspect_stage" {
			policy, e := h.store.BrokerPolicy(ctx)
			if e != nil {
				fail(503, "broker policy unavailable")
				return
			}
			poolUnderRepo, repoUnderGroup := false, false
			for _, r := range policy.Repositories {
				if r.ID == target.Repository {
					for _, p := range r.Pools {
						if p.ID == target.Pool {
							poolUnderRepo = true
						}
					}
				}
			}
			for _, g := range policy.Groups {
				if g.ID == target.Group {
					for _, r := range g.Repositories {
						if r == target.Repository {
							repoUnderGroup = true
						}
					}
				}
			}
			// A stage whose pinned pool no longer resolves the reviewed workflow
			// labels, or whose staged revision is ahead of the current broker
			// policy, can never be promoted: RepositoryMembership fails it
			// closed. Report that on inspection instead of a healthy-looking
			// stage, so a stale stage is never mistaken for a promotable one.
			if target.WorkflowLabelsDigest == "" {
				fail(409, "staged pool no longer resolves the reviewed workflow labels; refresh the staged pool and its workflow review before promotion")
				return
			}
			if target.StagedRevision < 0 || policy.Revision < target.StagedRevision {
				fail(409, "staged budget revision is newer than the current broker policy; refresh the staged membership before promotion")
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"github_id": in.ID, "pool_id": target.Pool, "repository_id": target.Repository, "group_id": target.Group, "staged_policy_revision": target.StagedRevision, "budget_policy_revision": policy.Revision, "policy_member": poolUnderRepo && repoUnderGroup, "promotion_adapter_available": h.repositoryFence != nil, "active": false})
			return
		}
		if err == nil && target.GitHubID == id {
			fence := confirmedRepositoryFence{h.repositoryFence, b}
			if in.Action == "promote" {
				plan, err = h.store.ConfirmRepositoryMembership(ctx, target, fence, in.Promotion)
			} else {
				plan, err = h.store.RepositoryMembership(ctx, target, fence, "", false)
			}
			if err == nil && in.Action == "promote" {
				// The membership is committed; the pool still needs an upstream
				// enable that no qualified adapter can dispatch on this release.
				// Journal the unresolved intent so a restart or a future adapter
				// cannot lose or duplicate the activation todo.
				intent, e := s.RecordStockRepositoryPoolEnable(ctx, garmmanagement.StockRepositoryPoolProof{RepositoryID: target.Repository, PoolID: target.Pool, GroupID: target.Group, StageRequestID: target.Stage, Existing: target.ExistingPool}, plan.Revision, plan.PolicyRevision)
				if e != nil {
					h.audit("promoted repository pool enable intent not journaled")
					fail(503, "pool membership committed, but the enable intent was not confirmed; review the saved membership receipt and retry without changing the pool")
					return
				}
				enableIntent = map[string]any{"request_id": intent.RequestID, "state": intent.State}
			}
		}
		if err != nil || plan.Revision == "" {
			fail(409, "membership was not confirmed; refresh the staged pool, current policy and qualified handoff")
			return
		}
		result := map[string]any{"github_id": in.ID, "pool_id": target.Pool, "repository_id": target.Repository, "group_id": target.Group, "promotion_revision": plan.Revision, "budget_policy_revision": plan.PolicyRevision, "max_runners": plan.MaxRunners, "budget_attached": in.Action == "promote", "active": false}
		if plan.Recovered {
			result["recovered_membership"] = true
		}
		if enableIntent != nil {
			result["enable_intent"] = enableIntent
		}
		_ = json.NewEncoder(w).Encode(result)
		return
	}
	if in.Action == "review" && in.Revision == "" && in.PolicyRevision == nil {
		plan, e := s.ReviewStockRepository(ctx, id)
		if e != nil {
			fail(http.StatusConflict, "repository cannot be reviewed under the current GitHub App grant")
			return
		}
		policyRev := int64(0)
		if plan.PoolStagingAvailable {
			p, x := h.store.BrokerPolicy(ctx)
			if x != nil {
				fail(http.StatusServiceUnavailable, "budget policy unavailable")
				return
			}
			policyRev = p.Revision
		}
		_ = json.NewEncoder(w).Encode(struct {
			garmmanagement.StockRepositoryReview
			PolicyRevision int64 `json:"budget_policy_revision"`
		}{plan, policyRev})
		return
	}
	hash, e := hex.DecodeString(in.Revision)
	if (!map[string]bool{"register": true, "recover": true, "stage": true, "attach": true}[in.Action]) || ((in.PolicyRevision != nil) != (in.Action == "attach")) || e != nil || len(hash) != 32 || hex.EncodeToString(hash) != in.Revision {
		fail(http.StatusBadRequest, "review required")
		return
	}
	if in.Action == "stage" || in.Action == "attach" {
		pool, e := s.StageStockRepositoryPool(ctx, id, in.Revision, in.Action == "attach")
		if e != nil {
			fail(http.StatusConflict, "disabled pool could not be staged; verify the approved pool and reconcile any unknown upstream outcome")
			return
		}
		if in.Action == "attach" {
			if e := stageStockRepositoryBudget(ctx, h.store, s, pool, *in.PolicyRevision); e != nil {
				fail(http.StatusConflict, "budget membership could not be staged; refresh the policy and check that the group is still available")
				return
			}
		}
		result := map[string]any{"github_id": in.ID, "repository_id": pool.RepositoryID, "pool_id": pool.PoolID, "group_id": pool.GroupID, "registered": true, "pool_staged": true, "budget_staged": in.Action == "attach", "budget_attached": false, "active": false, "immutable_binding": false}
		if pool.Existing {
			result["existing_pool"] = true
		}
		_ = json.NewEncoder(w).Encode(result)
		return
	}
	v, e := s.ConfirmStockRepository(ctx, id, in.Revision, in.Action == "recover")
	switch {
	case errors.Is(e, garmmanagement.ErrStockRegistrationUnverified):
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"code": "stock_registration_unverified", "error": "the historical receipt is retained, but the exact GARM repository and GitHub identity could not be verified; no new registration was attempted"})
	case errors.Is(e, garmmanagement.ErrBlocked) || errors.Is(e, garmmanagement.ErrOutcomeUnknown) || errors.Is(e, garmmanagement.ErrJournal):
		fail(http.StatusConflict, "registration unconfirmed; reconcile the journal before another write")
	case e != nil:
		fail(http.StatusConflict, "registration refused; refresh repository and credential review")
	case !v.Confirmed || !v.StockBindingObserved || v.Plan.GitHubRepositoryID != id:
		fail(http.StatusServiceUnavailable, "registration confirmation unavailable")
	default:
		_ = json.NewEncoder(w).Encode(map[string]any{"github_id": in.ID, "repository_id": v.RepositoryID, "registered": true, "pool_staged": false, "budget_staged": false, "budget_attached": false, "active": false, "immutable_binding": false})
	}
}

// Confirm the reviewed broker policy WITHOUT mutating it. A disabled pool
// does not yet have authoritative admission profile/route evidence.
func stageStockRepositoryBudget(ctx context.Context, store *admission.SQLiteStore, s stockRepoEnrollment, proof garmmanagement.StockRepositoryPoolProof, expected int64) error {
	p, e := store.BrokerPolicy(ctx)
	if e != nil {
		return e
	}
	if p.Revision != expected {
		return admission.ErrBrokerConflict
	}
	found := false
	for _, g := range p.Groups {
		if g.ID == proof.GroupID {
			found = true
		}
		for _, r := range g.Repositories {
			if r == proof.RepositoryID {
				return admission.ErrGroupMembership
			}
		}
		for _, pool := range g.Pools {
			if pool == proof.PoolID {
				return admission.ErrGroupMembership
			}
		}
	}
	if !found {
		return admission.ErrGroupMembership
	}
	for _, r := range p.Repositories {
		if r.ID == proof.RepositoryID {
			return admission.ErrGroupMembership
		}
		for _, pool := range r.Pools {
			if pool.ID == proof.PoolID {
				return admission.ErrGroupMembership
			}
		}
	}
	// This records intent, not effective policy. A group/policy change after
	// this observation cannot enable runners; promotion must re-check both.
	return s.RecordStockRepositoryBudget(ctx, proof, p.Revision)
}
