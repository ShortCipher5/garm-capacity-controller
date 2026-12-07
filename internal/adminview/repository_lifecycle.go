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
type RepositoryLifecycleView struct {
	admission.RepositoryLifecycleSummary
	UpstreamGarmFound             bool   `json:"upstream_garm_found"`
	UpstreamOwner                 string `json:"upstream_owner,omitempty"`
	UpstreamName                  string `json:"upstream_name,omitempty"`
	UpstreamPoolBalancingType     string `json:"upstream_pool_balancing_type,omitempty"`
	UpstreamEnabledPoolCount      int    `json:"upstream_enabled_pool_count"`
	GarmRemovalSupported          bool   `json:"garm_removal_supported"`
	GarmRemovalGuidance           string `json:"garm_removal_guidance"`
	GitHubRepositoryDeleteBlocked bool   `json:"github_repository_delete_blocked"`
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
			snap, snapErr := h.garm.Snapshot(ctx)
			cancel()
			if snapErr == nil && snap.SettingsAvailable {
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
	if !sameOrigin(r) {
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
	case "/admin/api/v1/garm/repository-pause":
		var req struct {
			Revision     int64  `json:"revision"`
			RepositoryID string `json:"repository_id"`
			Reason       string `json:"reason"`
		}
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
			fail(http.StatusBadRequest, "invalid repository pause request")
			return
		}
		nextRev, err := h.store.PauseRepositoryClaims(r.Context(), req.Revision, req.RepositoryID, req.Reason)
		switch {
		case errors.Is(err, admission.ErrBrokerConflict):
			fail(http.StatusConflict, "broker policy revision changed; refresh before retrying")
		case errors.Is(err, admission.ErrRepositoryNotLinked):
			fail(http.StatusNotFound, "repository is not linked in controller policy")
		case errors.Is(err, admission.ErrDenied):
			fail(http.StatusBadRequest, "invalid repository pause request")
		case err != nil:
			fail(http.StatusServiceUnavailable, "repository pause outcome unavailable; refresh policy and audit")
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"paused":          true,
				"repository_id":   req.RepositoryID,
				"policy_revision": nextRev,
			})
		}

	case "/admin/api/v1/garm/repository-unlink":
		var req struct {
			Revision     int64  `json:"revision"`
			RepositoryID string `json:"repository_id"`
			Reason       string `json:"reason"`
		}
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
			fail(http.StatusBadRequest, "invalid repository unlink request")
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
		if summary.InBrokerPolicy {
			fail(http.StatusUnprocessableEntity, "unlink the repository from controller policy before removing its GARM registration")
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
		case err != nil:
			fail(http.StatusServiceUnavailable, "GARM repository removal outcome unknown; do not retry blindly")
		default:
			_ = json.NewEncoder(w).Encode(receipt)
		}
	}
}
