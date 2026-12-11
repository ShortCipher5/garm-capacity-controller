package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// RepositoryRemovalBackend implements explicit GARM repository registration
// removal ONLY against a compatible garm-repository-origin/v1 endpoint.
// Stock GARM v0.2.2 is unsupported and must fail closed with
// garmapi.ErrOriginCapabilityUnsupported; GitHub repositories are NEVER deleted.
type RepositoryRemovalBackend interface {
	RemoveRepositoryOrigin(context.Context, garmapi.RepositoryRemovalRequest) (garmapi.RepositoryRemovalReceipt, error)
}

// SetRepositoryRemovalBackend registers an optional compatible GARM repository
// registration removal backend. When unset, POST /admin/api/v1/garm/repository-remove
// fails closed with HTTP 501 and explicit manual Stock GARM v0.2.2 guidance.
func (h *Handler) SetRepositoryRemovalBackend(backend RepositoryRemovalBackend) error {
	if backend == nil {
		return ErrConfiguration
	}
	h.repositoryRemoval = backend
	return nil
}

// RepositoryLifecycleView combines authoritative controller policy/charge state
// with explicit capability boundaries for controller unlink vs upstream GARM
// registration removal.
type repositoryPolicyRequest struct {
	PoolRecipeID         string `json:"pool_recipe_id,omitempty"`
	NewRouteReviewSHA256 string `json:"new_route_review_sha256,omitempty"`
	Revision             int64  `json:"revision"`
	DormantRevision      int64  `json:"dormant_revision,omitempty"`
	RepositoryID         string `json:"repository_id"`
	PoolID               string `json:"pool_id"`
	HostID               string `json:"host_id,omitempty"`
	Reason               string `json:"reason"`
	StageOnly            bool   `json:"stage_only,omitempty"`
}

type RepositoryLifecycleView struct {
	PoolRecipes []stockPoolRecipeChoice `json:"pool_recipes,omitempty"`
	admission.RepositoryLifecycleSummary
	UpstreamGarmFound             bool                          `json:"upstream_garm_found"`
	UpstreamOwner                 string                        `json:"upstream_owner,omitempty"`
	UpstreamName                  string                        `json:"upstream_name,omitempty"`
	UpstreamPoolBalancingType     string                        `json:"upstream_pool_balancing_type,omitempty"`
	UpstreamEnabledPoolCount      int                           `json:"upstream_enabled_pool_count"`
	GarmRemovalSupported          bool                          `json:"garm_removal_supported"`
	GarmRemovalGuidance           string                        `json:"garm_removal_guidance"`
	GitHubRepositoryDeleteBlocked bool                          `json:"github_repository_delete_blocked"`
	ManagementEnabled             bool                          `json:"management_enabled"`
	StockHandoff                  *stockRepositoryLifecycleView `json:"stock_handoff,omitempty"`
	UpstreamObservedAt            *time.Time                    `json:"upstream_observed_at,omitempty"`
}

func (h *Handler) serveRepositoryLifecycle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, message string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
	}

	if strings.HasPrefix(r.URL.Path, "/admin/api/v1/garm/repository-lifecycle/") {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			fail(http.StatusMethodNotAllowed, "GET required")
			return
		}
		if !adminAuthenticated(r, h.tokenHash) {
			h.audit("admin authentication rejected")
			fail(http.StatusUnauthorized, "read token rejected")
			return
		}
		repoID := strings.TrimPrefix(r.URL.Path, "/admin/api/v1/garm/repository-lifecycle/")
		if repoID == "" || strings.Contains(repoID, "/") {
			fail(http.StatusBadRequest, "invalid repository identifier")
			return
		}
		recipe := r.URL.Query().Get("pool_recipe_id")
		if r.URL.RawQuery != "" && (r.URL.RawQuery != "pool_recipe_id="+recipe || !admission.ValidOnboardingRequestID(recipe) || h.matchStockPoolRecipe(repoID, recipe) == nil) {
			fail(http.StatusBadRequest, "unknown commissioned pool recipe")
			return
		}
		summary, err := h.store.ReadRepositoryLifecycle(r.Context(), repoID)
		if errors.Is(err, admission.ErrDenied) {
			fail(http.StatusBadRequest, "invalid repository identifier")
			return
		}
		if err != nil {
			fail(http.StatusServiceUnavailable, "repository lifecycle unavailable")
			return
		}
		view := RepositoryLifecycleView{
			RepositoryLifecycleSummary:    summary,
			GarmRemovalSupported:          h.repositoryRemoval != nil,
			GitHubRepositoryDeleteBlocked: true,
			ManagementEnabled:             h.management,
			GarmRemovalGuidance: "Automatic GARM repository registration removal requires a compatible garm-repository-origin/v1 endpoint " +
				"advertising repository_removal. On stock GARM v0.2.2, first pause and unlink the repository in the controller, then remove " +
				"the registration manually in Stock GARM administration. The controller never deletes GitHub repositories.",
		}
		if h.repositoryRemoval != nil {
			view.GarmRemovalGuidance = "Compatible garm-repository-origin/v1 removal backend is configured. Unlink from controller policy first; " +
				"removing a GARM registration removes only the GARM registration and never deletes the GitHub repository."
		}
		if h.garm != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			at := time.Now().UTC()
			snap, snapErr := h.garm.Snapshot(ctx)
			cancel()
			if snapErr == nil && snap.SettingsAvailable {
				view.UpstreamObservedAt = &at
				for _, repo := range snap.Settings.Repositories {
					if repo.ID == repoID {
						view.UpstreamGarmFound = true
						view.UpstreamOwner = repo.Owner
						view.UpstreamName = repo.Name
						view.UpstreamPoolBalancingType = repo.Balancer
						break
					}
				}
				for _, pool := range snap.Settings.Pools {
					if pool.RepositoryID == repoID && pool.Enabled {
						view.UpstreamEnabledPoolCount++
					}
				}
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		view.PoolRecipes = h.stockPoolRecipeChoices(repoID)
		view.StockHandoff = h.stockRepositoryLifecycle(ctx, summary, recipe)
		_ = json.NewEncoder(w).Encode(view)
		return
	}

	// Write endpoints require management enabled, management write token, same-origin, and JSON.
	if !h.management {
		fail(http.StatusNotFound, "management disabled")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !adminAuthenticated(r, h.writeHash) {
		h.audit("management authentication rejected")
		fail(http.StatusUnauthorized, "management token rejected")
		return
	}
	stockAction := r.URL.Path == "/admin/api/v1/garm/repository-link-policy" || r.URL.Path == "/admin/api/v1/garm/repository-verify-removal"
	if !sameOrigin(r) || (stockAction && r.Header.Get("Origin") == "") {
		fail(http.StatusForbidden, "same origin required")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		fail(http.StatusUnsupportedMediaType, "JSON required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	if err != nil || len(body) > 4096 {
		fail(http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	if !uniqueJSON(body) {
		fail(http.StatusBadRequest, "invalid repository lifecycle request")
		return
	}

	switch r.URL.Path {
	case "/admin/api/v1/garm/repository-link-policy":
		var req repositoryPolicyRequest
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
			fail(http.StatusBadRequest, "invalid repository policy link request")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		result, err := h.linkStockRepositoryPolicy(ctx, req)
		if err != nil {
			code, message := repositoryPolicyError(err)
			fail(code, message)
			return
		}
		_ = json.NewEncoder(w).Encode(result)
	case "/admin/api/v1/garm/repository-verify-removal":
		var req struct {
			RepositoryID string `json:"repository_id"`
		}
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
			fail(http.StatusBadRequest, "invalid native removal verification request")
			return
		}
		c := h.matchStockRepository(req.RepositoryID)
		if c == nil {
			fail(http.StatusNotFound, "no commissioned manual repository handoff")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		if !c.mu.TryLock() {
			fail(http.StatusConflict, "repository handoff is busy")
			return
		}
		defer c.mu.Unlock()
		summary, err := h.store.ReadRepositoryLifecycle(ctx, req.RepositoryID)
		dormant, dormantErr := h.store.StockRepositoryDormantLink(ctx, req.RepositoryID)
		if err != nil || dormantErr != nil || summary.InBrokerPolicy || dormant.State == "linked" {
			fail(http.StatusUnprocessableEntity, "unlink from controller policy before verifying native removal")
			return
		}
		result, err := c.handoff.VerifyRemoval(ctx)
		if err != nil {
			fail(http.StatusConflict, "native GARM removal could not be verified; reconcile in native GARM")
			return
		}
		_ = json.NewEncoder(w).Encode(result)
	case "/admin/api/v1/garm/repository-pause", "/admin/api/v1/garm/repository-resume":
		var req struct {
			Revision     int64  `json:"revision"`
			RepositoryID string `json:"repository_id"`
			Reason       string `json:"reason"`
		}
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
			fail(http.StatusBadRequest, "invalid repository placement change")
			return
		}
		if c := h.matchStockRepository(req.RepositoryID); c != nil {
			if !c.mu.TryLock() {
				fail(http.StatusConflict, "repository lifecycle operation in progress")
				return
			}
			defer c.mu.Unlock()
		}
		pause := r.URL.Path == "/admin/api/v1/garm/repository-pause"
		change := h.store.PauseRepositoryClaims
		if !pause {
			change = h.store.ResumeRepositoryClaims
		}
		nextRev, err := change(r.Context(), req.Revision, req.RepositoryID, req.Reason)
		switch {
		case errors.Is(err, admission.ErrBrokerConflict):
			fail(http.StatusConflict, "broker policy revision changed; refresh before retrying")
		case errors.Is(err, admission.ErrRepositoryResumeUnavailable):
			fail(http.StatusUnprocessableEntity, "no saved limits for this pause; review repository and pool limits in scaling policy")
		case errors.Is(err, admission.ErrRepositoryNotLinked):
			fail(http.StatusNotFound, "repository is not linked in controller policy")
		case errors.Is(err, admission.ErrDenied):
			fail(http.StatusBadRequest, "invalid repository placement change")
		case err != nil:
			fail(http.StatusServiceUnavailable, "repository placement change outcome unavailable; refresh policy and audit")
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"paused":          pause,
				"repository_id":   req.RepositoryID,
				"policy_revision": nextRev,
			})
		}

	case "/admin/api/v1/garm/repository-unlink":
		var req struct {
			PoolRecipeID    string `json:"pool_recipe_id,omitempty"`
			PoolID          string `json:"pool_id,omitempty"`
			Revision        int64  `json:"revision"`
			DormantRevision int64  `json:"dormant_revision,omitempty"`
			RepositoryID    string `json:"repository_id"`
			Reason          string `json:"reason"`
		}
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
			fail(http.StatusBadRequest, "invalid repository unlink request")
			return
		}
		c := h.matchStockPoolRecipe(req.RepositoryID, req.PoolRecipeID)
		if (req.PoolRecipeID != "" && (c == nil || req.DormantRevision <= 0 || !admission.ValidOnboardingRequestID(req.PoolID))) || (req.PoolRecipeID == "" && req.PoolID != "") {
			fail(http.StatusBadRequest, "invalid dormant pool selection")
			return
		}
		if c != nil {
			if !c.mu.TryLock() {
				fail(http.StatusConflict, "repository lifecycle operation in progress")
				return
			}
			defer c.mu.Unlock()
		}
		if req.DormantRevision != 0 {
			var err error
			if req.PoolRecipeID == "" {
				err = h.store.WithdrawStockRepositoryDormantLink(r.Context(), req.RepositoryID, req.DormantRevision, req.Reason)
			} else {
				err = h.store.WithdrawStockPoolDormantLink(r.Context(), req.RepositoryID, req.PoolID, req.PoolRecipeID, req.DormantRevision, req.Reason)
			}
			if err != nil {
				code, message := repositoryPolicyError(err)
				fail(code, message)
				return
			}
			receipt := map[string]any{"unlinked": true, "repository_id": req.RepositoryID, "dormant_revision": req.DormantRevision}
			if req.PoolRecipeID != "" {
				receipt["pool_id"], receipt["pool_recipe_id"] = req.PoolID, req.PoolRecipeID
			}
			_ = json.NewEncoder(w).Encode(receipt)
			return
		}
		nextRev, err := h.store.UnlinkRepository(r.Context(), req.Revision, req.RepositoryID, req.Reason)
		switch {
		case errors.Is(err, admission.ErrBrokerConflict):
			fail(http.StatusConflict, "broker policy revision changed; refresh before retrying")
		case errors.Is(err, admission.ErrRepositoryNotLinked):
			fail(http.StatusNotFound, "repository is not linked in controller policy")
		case errors.Is(err, admission.ErrRepositoryUnlinkBlocked):
			fail(http.StatusUnprocessableEntity, "repository unlink blocked; pause claims and ensure zero active charges, inventory, and server group links first")
		case errors.Is(err, admission.ErrDenied):
			fail(http.StatusBadRequest, "invalid repository unlink request")
		case err != nil:
			fail(http.StatusServiceUnavailable, "repository unlink outcome unavailable; refresh policy and audit")
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"unlinked":                    true,
				"repository_id":               req.RepositoryID,
				"policy_revision":             nextRev,
				"garm_registration_untouched": true,
				"github_repository_untouched": true,
			})
		}

	case "/admin/api/v1/garm/repository-remove":
		var req garmapi.RepositoryRemovalRequest
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || !req.Valid() {
			fail(http.StatusBadRequest, "invalid repository removal request")
			return
		}
		if h.repositoryRemoval == nil {
			fail(http.StatusNotImplemented, "automatic GARM repository registration removal is unavailable on stock GARM v0.2.2; unlink from controller policy first and remove the registration manually in Stock GARM (GitHub repository is never deleted)")
			return
		}
		// Require repository to be unlinked from controller policy before upstream removal.
		summary, err := h.store.ReadRepositoryLifecycle(r.Context(), req.RepositoryID)
		if err != nil {
			fail(http.StatusServiceUnavailable, "repository lifecycle unavailable")
			return
		}
		if summary.InBrokerPolicy || !summary.UnlinkRecorded {
			fail(http.StatusUnprocessableEntity, "record a safe controller unlink before removing its GARM registration")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		receipt, err := h.repositoryRemoval.RemoveRepositoryOrigin(ctx, req)
		switch {
		case errors.Is(err, garmapi.ErrOriginCapabilityUnsupported):
			fail(http.StatusNotImplemented, "upstream GARM server does not support atomic repository registration removal; remove the registration manually in Stock GARM (GitHub repository is never deleted)")
		case errors.Is(err, garmapi.ErrOriginConflict):
			fail(http.StatusConflict, "GARM repository removal conflicted with existing upstream pools or runners")
		case err != nil || !receipt.Matches(req):
			fail(http.StatusServiceUnavailable, "GARM repository removal outcome unknown; do not retry blindly")
		default:
			_ = json.NewEncoder(w).Encode(receipt)
		}
	}
}
