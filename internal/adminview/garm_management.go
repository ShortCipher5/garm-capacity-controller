package adminview

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

// GarmOverview contains only scoped sanitized settings and journal status, never
// provider specs, credentials, runner bootstrap, raw jobs or raw API responses.
type GarmChangeEvent struct {
	RequestID string          `json:"request_id"`
	Kind      string          `json:"kind"`
	Target    string          `json:"target"`
	State     string          `json:"state"`
	Reason    string          `json:"reason"`
	CreatedAt string          `json:"created_at"`
	Before    json.RawMessage `json:"before"`
	Desired   json.RawMessage `json:"desired"`
	Result    json.RawMessage `json:"result,omitempty"`
}
type GarmOverview struct {
	DisabledPoolStageReviewAvailable       bool                       `json:"disabled_pool_stage_review_available,omitempty"`
	RepositoryPreactivationReviewAvailable bool                       `json:"repository_preactivation_review_available,omitempty"`
	PolicyCapReconciler                    *brokerinput.CapStatus     `json:"policy_cap_reconciler,omitempty"`
	ManagedHistoryAvailable                bool                       `json:"managed_history_available,omitempty"`
	MaximumReductionOnly                   bool                       `json:"maximum_reduction_only,omitempty"`
	ScaleSetInventory                      *garmapi.ScaleSetDiscovery `json:"scaleset_inventory,omitempty"`
	DiscoveryOnly                          bool                       `json:"discovery_only,omitempty"`
	PoolInventory                          *garmapi.PoolDiscovery     `json:"pool_inventory,omitempty"`
	HistoryTruncated                       bool                       `json:"history_truncated"`
	History                                []GarmChangeEvent          `json:"history"`
	SettingsAvailable                      bool                       `json:"settings_available"`
	Settings                               garmapi.ManagementSnapshot `json:"settings"`
	WritesEnabled                          bool                       `json:"writes_enabled"`
	WriteBlocked                           bool                       `json:"write_blocked"`
	ManagedClientWriteHold                 bool                       `json:"managed_client_write_hold,omitempty"`
	Pending                                *GarmPending               `json:"pending,omitempty"`
}
type GarmPending struct {
	State               string    `json:"state,omitempty"`
	ResolutionAvailable bool      `json:"resolution_available"`
	RequestID           string    `json:"request_id"`
	Kind                string    `json:"kind"`
	Target              string    `json:"target"`
	StartedAt           time.Time `json:"started_at"`
	// OriginalReceiptRequired is a recovery diagnostic, never an action.
	OriginalReceiptRequired bool `json:"original_receipt_required,omitempty"`
	// RegistrationOriginRecovery is a fixed evidence code, never a UUID,
	// credentials, scope details, an action, or a statement of remote outcome.
	RegistrationOriginRecovery   string `json:"registration_origin_recovery,omitempty"`
	OriginalAckReadbackAvailable bool   `json:"original_ack_readback_available,omitempty"`
}

// pendingDisplayState copies only the two unresolved journal states. It is
// diagnostic metadata, not a determination of dispatch or resolution authority.
func pendingDisplayState(state string) string {
	if state == "pending" || state == "unknown" {
		return state
	}
	return ""
}

// GarmManager must durably journal intent/audit before a remote mutation and
// block ambiguous or interrupted writes across restarts. The raw API client
// deliberately does not satisfy this interface. v0.2.1 offers no external CAS.
type GarmManager interface {
	Snapshot(context.Context) (GarmOverview, error)
	UpdatePool(context.Context, string, string, string, garmapi.PoolUpdate, string) (garmapi.ManagedPool, error)
	UpdateRepositoryBalancer(context.Context, string, string, string, string, string) (garmapi.ManagedRepository, error)
	// ResolvePool re-presents one pending pool write to obtain its
	// authoritative outcome; it errors when no such pending intent exists.
	ResolvePool(context.Context, string) (garmapi.ManagedPool, error)
}

type GarmChange struct {
	RequestID   string              `json:"request_id"`
	Target      string              `json:"target"`
	Fingerprint string              `json:"fingerprint"`
	Reason      string              `json:"reason"`
	Pool        *garmapi.PoolUpdate `json:"pool,omitempty"`
	Balancer    string              `json:"balancer,omitempty"`
}

// SetGarmManager is startup-only. A separate opt-in controls remote writes even
// when local ledger policy writes are enabled. Discovery still needs read auth.
func (h *Handler) SetGarmManager(manager GarmManager, writes bool) error {
	if manager == nil || (writes && (!h.management || len(h.stockScopes) > 0)) {
		return ErrConfiguration
	}
	h.garm = manager
	h.garmWrites = writes
	h.remoteFlight = make(chan struct{}, 1)
	return nil
}
func adminAuthenticated(r *http.Request, expected [32]byte) bool {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	presented := sha256.Sum256([]byte(values[0]))
	return subtle.ConstantTimeCompare(expected[:], presented[:]) == 1
}
func sameOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Scheme != "https" || parsed.Host != r.Host || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
			return false
		}
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site == "" || site == "same-origin" || site == "none"
}
func managementText(value string, max int) bool {
	if len(value) > max || strings.TrimSpace(value) == "" || !utf8.ValidString(value) {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

type disabledPoolStageReviewReader interface {
	disabledPoolStageReviewEnabled() bool
	reviewDisabledPoolStage(context.Context) (garmmanagement.DisabledPoolStageReview, error)
}

// Both the authenticated overview and the route use this same startup gate.
// Availability describes configuration, not a confirmed disabled observation.
func (h *Handler) disabledPoolStageReader() disabledPoolStageReviewReader {
	reader, ok := h.garm.(disabledPoolStageReviewReader)
	if !ok || !reader.disabledPoolStageReviewEnabled() || h.garmWrites {
		return nil
	}
	return reader
}

func (h *Handler) serveGarm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fail := func(code int, message string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
	}
	if strings.HasPrefix(r.URL.Path, "/admin/api/v1/garm/repository-lifecycle/") ||
		r.URL.Path == "/admin/api/v1/garm/repository-pause" ||
		r.URL.Path == "/admin/api/v1/garm/repository-resume" ||
		r.URL.Path == "/admin/api/v1/garm/repository-unlink" ||
		r.URL.Path == "/admin/api/v1/garm/repository-link-policy" ||
		r.URL.Path == "/admin/api/v1/garm/repository-verify-removal" ||
		r.URL.Path == "/admin/api/v1/garm/repository-remove" {
		h.serveRepositoryLifecycle(w, r)
		return
	}
	if h.garm == nil {
		fail(http.StatusNotFound, "Garm management unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if r.URL.Path == repositoryOriginalAckRecoveryPath {
		h.serveOriginalRegistrationRecovery(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/garm/repository-preactivation-review" {
		w.Header().Set("Cache-Control", "no-store")
		reader, ok := h.garm.(interface {
			repositoryPreactivationEnabled() bool
			reviewRepositoryPreactivation(context.Context) (garmmanagement.RepositoryPreactivationReview, error)
		})
		if !ok || !reader.repositoryPreactivationEnabled() || h.garmWrites {
			fail(http.StatusNotFound, "repository preactivation review unavailable")
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			fail(http.StatusMethodNotAllowed, "GET required")
			return
		}
		if !adminAuthenticated(r, h.tokenHash) {
			fail(http.StatusUnauthorized, "read token rejected")
			return
		}
		if r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fail(http.StatusBadRequest, "unexpected request input")
			return
		}
		review, err := reader.reviewRepositoryPreactivation(ctx)
		if err != nil || ctx.Err() != nil || !review.RegistrationAcknowledged || !review.PoolDisabled ||
			review.ActivationAllowed || review.PoolObservedAt.IsZero() || review.PoolObservedAt.After(time.Now()) {
			fail(http.StatusServiceUnavailable, "configured repository and disabled pool provenance not confirmed")
			return
		}
		_ = json.NewEncoder(w).Encode(review)
		return
	}
	if r.URL.Path == "/admin/api/v1/garm/disabled-pool-stage-review" {
		w.Header().Set("Cache-Control", "no-store")
		reader := h.disabledPoolStageReader()
		if reader == nil {
			fail(http.StatusNotFound, "disabled-pool stage review unavailable")
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			fail(http.StatusMethodNotAllowed, "GET required")
			return
		}
		if !adminAuthenticated(r, h.tokenHash) {
			fail(http.StatusUnauthorized, "read token rejected")
			return
		}
		if r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fail(http.StatusBadRequest, "unexpected request input")
			return
		}
		review, err := reader.reviewDisabledPoolStage(ctx)
		if err != nil || ctx.Err() != nil || !review.PoolDisabled || review.ActivationAllowed ||
			review.ObservedAt.IsZero() || review.ObservedAt.After(time.Now()) {
			fail(http.StatusServiceUnavailable, "exact disabled-pool stage not verified")
			return
		}
		_ = json.NewEncoder(w).Encode(review)
		return
	}
	if r.URL.Path == "/admin/api/v1/garm" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			fail(http.StatusMethodNotAllowed, "GET required")
			return
		}
		if !adminAuthenticated(r, h.tokenHash) {
			h.audit("Garm discovery authentication rejected")
			fail(http.StatusUnauthorized, "read token rejected")
			return
		}
		view, err := h.garm.Snapshot(ctx)
		if err != nil {
			h.audit("Garm management snapshot unavailable")
			fail(http.StatusServiceUnavailable, "Garm settings unavailable")
			return
		}
		view.WritesEnabled = view.WritesEnabled && h.garmWrites && h.management
		view.DisabledPoolStageReviewAvailable = h.disabledPoolStageReader() != nil &&
			!view.WritesEnabled && !view.Settings.WritesEnabled && !view.DiscoveryOnly && !view.MaximumReductionOnly
		if view.Pending != nil && (!h.garmOriginalAckRecovery || h.garmWrites) {
			view.Pending.OriginalAckReadbackAvailable = false
		}
		view = withBoundedScaleSetInventory(view)
		data, err := json.Marshal(view)
		if err != nil || len(data) > 2<<20 {
			fail(http.StatusServiceUnavailable, "Garm settings unavailable")
			return
		}
		_, _ = w.Write(append(data, '\n'))
		return
	}
	if r.URL.Path != "/admin/api/v1/garm/pool" && r.URL.Path != "/admin/api/v1/garm/repository" && r.URL.Path != "/admin/api/v1/garm/resolve" {
		fail(http.StatusNotFound, "Garm management unavailable")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !h.management || !h.garmWrites {
		fail(http.StatusNotFound, "Garm writes disabled")
		return
	}
	if !adminAuthenticated(r, h.writeHash) {
		h.audit("Garm management authentication rejected")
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
	if r.URL.Path == "/admin/api/v1/garm/resolve" {
		body, err := io.ReadAll(io.LimitReader(r.Body, 8193))
		if err != nil || len(body) > 8192 {
			fail(http.StatusRequestEntityTooLarge, "request too large")
			return
		}
		var resolve struct {
			RequestID string `json:"request_id"`
		}
		decoder := json.NewDecoder(strings.NewReader(string(body)))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&resolve) != nil || decoder.Decode(new(any)) != io.EOF || !managementText(resolve.RequestID, 64) {
			fail(http.StatusBadRequest, "invalid Garm resolve request")
			return
		}
		select {
		case h.remoteFlight <- struct{}{}:
			defer func() { <-h.remoteFlight }()
		default:
			fail(http.StatusConflict, "another Garm change is in progress; refresh before retrying")
			return
		}
		_, err = h.garm.ResolvePool(ctx, resolve.RequestID)
		switch {
		case errors.Is(err, garmapi.ErrManagementConflict):
			fail(http.StatusConflict, "no matching pending Garm pool write")
		case errors.Is(err, garmapi.ErrManagementOutcomeUnknown):
			h.audit("Garm pending write still unknown after resolution attempt")
			fail(http.StatusServiceUnavailable, "Garm write outcome still unknown; the pending entry is retained; do not retry blindly")
		case errors.Is(err, garmapi.ErrManagementDisabled):
			fail(http.StatusNotFound, "Garm writes disabled")
		case err != nil:
			fail(http.StatusServiceUnavailable, "Garm resolution unavailable; refresh journal status")
		default:
			_ = json.NewEncoder(w).Encode(map[string]bool{"recorded_confirmed": true})
		}
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	if err != nil || len(body) > 8192 {
		fail(http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	if !uniqueJSON(body) {
		fail(http.StatusBadRequest, "invalid Garm settings change")
		return
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var change GarmChange
	if decoder.Decode(&change) != nil || decoder.Decode(new(any)) != io.EOF || !managementText(change.RequestID, 64) || !managementText(change.Target, 64) || len(change.Fingerprint) != 64 || !managementText(change.Reason, 256) {
		fail(http.StatusBadRequest, "invalid Garm settings change")
		return
	}
	if (r.URL.Path == "/admin/api/v1/garm/pool" && (change.Pool == nil || change.Balancer != "")) || (r.URL.Path == "/admin/api/v1/garm/repository" && (change.Pool != nil || change.Balancer == "")) {
		fail(http.StatusBadRequest, "invalid Garm settings change")
		return
	}
	select {
	case h.remoteFlight <- struct{}{}:
		defer func() { <-h.remoteFlight }()
	default:
		fail(http.StatusConflict, "another Garm change is in progress; refresh before retrying")
		return
	}
	if c := h.stockRepositoryHandoff; c != nil {
		if !c.mu.TryLock() {
			fail(http.StatusConflict, "repository lifecycle operation in progress")
			return
		}
		defer c.mu.Unlock()
		if !h.stockRepositorySettingsAllowed(ctx, c, change) {
			fail(http.StatusConflict, "current verified repository link and exact pool policy assignment are required")
			return
		}
	}
	if change.Pool != nil {
		_, err = h.garm.UpdatePool(ctx, change.RequestID, change.Target, change.Fingerprint, *change.Pool, change.Reason)
	} else {
		_, err = h.garm.UpdateRepositoryBalancer(ctx, change.RequestID, change.Target, change.Fingerprint, change.Balancer, change.Reason)
	}
	switch {
	case errors.Is(err, garmapi.ErrManagementConflict):
		fail(http.StatusConflict, "Garm settings changed; refresh and review a new change")
	case errors.Is(err, garmapi.ErrManagementUnsafe):
		fail(http.StatusBadRequest, "unsupported or unsafe Garm settings change")
	case errors.Is(err, garmapi.ErrManagementDisabled):
		fail(http.StatusNotFound, "Garm writes disabled")
	case err != nil:
		h.audit("Garm management outcome unavailable")
		fail(http.StatusServiceUnavailable, "Garm change outcome unavailable; refresh journal status; do not retry")
	default:
		_ = json.NewEncoder(w).Encode(map[string]bool{"recorded_confirmed": true})
	}
}
