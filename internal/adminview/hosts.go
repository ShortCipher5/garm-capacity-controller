package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/onboarding"
)

// enrollHostRequest is the explicit operator enrollment action. It is distinct
// from discovery: nothing here reads a backend, and discovery never enrolls.
// A review references server-recorded discovery. Manual enrollment has no
// detected totals; browser-supplied observations are rejected.
type enrollHostRequest struct {
	Name   string                     `json:"name"`
	Budget admission.Resources        `json:"budget"`
	Review *admission.DiscoveryReview `json:"review,omitempty"`
	Mode   string                     `json:"mode"`
}

// SetHostEnrollmentGuard attaches a startup-only authority check invoked before
// enrolling a host from a discovery review (e.g., clean-baseline receipt expiry
// or withdrawal enforcement across review -> apply -> enrollment).
func (h *Handler) SetHostEnrollmentGuard(guard func(context.Context, admission.DiscoveryReview) error) {
	if h != nil {
		h.hostEnrollGuard = guard
	}
}

// serveHosts enrolls a NEW ledger host. It requires the separately authorized
// management role: enrollment is a policy-shape write, not a probe. The
// admission store rejects duplicate names, enabled initial modes and invalid
// budgets; this handler only maps those durable outcomes.
func (h *Handler) serveHosts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fail := func(status int, message string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
	}
	if !h.management {
		fail(http.StatusNotFound, "host enrollment unavailable")
		return
	}
	if r.URL.Path != "/admin/api/v1/hosts" {
		fail(http.StatusNotFound, "host enrollment unavailable")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !adminAuthenticated(r, h.writeHash) {
		h.audit("host enrollment authentication rejected")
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
	body, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	if err != nil || len(body) > 8192 {
		fail(http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	if !uniqueJSON(body) {
		fail(http.StatusBadRequest, "invalid host enrollment")
		return
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var request enrollHostRequest
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF {
		fail(http.StatusBadRequest, "invalid host enrollment")
		return
	}
	var enrollErr error
	var connected *admission.ConnectedHostEnrollment
	if request.Review != nil {
		if h.hostEnrollGuard != nil {
			if err := h.hostEnrollGuard(r.Context(), *request.Review); err != nil {
				fail(http.StatusConflict, "host already enrolled or discovery review expired, superseded, mismatched or consumed; refresh before retrying")
				return
			}
		}
		// Only the durable source classification selects a dynamic enrollment.
		// The caller can choose a saved review, not a transport, pool or proof.
		_, lookupErr := h.store.Connection(r.Context(), request.Review.Profile)
		switch {
		case lookupErr == nil:
			if !h.guidedOnboarding || h.onboarding == nil || h.onboarding.Connections() == nil {
				fail(http.StatusConflict, "guided host enrollment is not configured for this connector; no host was enrolled")
				return
			}
			receipt, err := h.onboarding.Connections().EnrollReviewedHost(r.Context(), *request.Review, request.Name, request.Budget, request.Mode)
			enrollErr = err
			if err == nil {
				connected = &receipt
			}
		case errors.Is(lookupErr, admission.ErrDenied):
			// Legacy store independently rejects a dynamic review if one was
			// created after the read-only classification.
			enrollErr = h.store.EnrollHostFromReview(r.Context(), request.Name, request.Budget, request.Mode, *request.Review)
		default:
			fail(http.StatusServiceUnavailable, "current connector identity unavailable; no host was enrolled")
			return
		}
	} else {
		enrollErr = h.store.EnrollHost(r.Context(), request.Name, request.Budget, request.Mode)
	}
	if err := enrollErr; err != nil {
		switch {
		case errors.Is(err, admission.ErrConflict):
			fail(http.StatusConflict, "host already enrolled or discovery review expired, superseded, mismatched or consumed; refresh before retrying")
		case errors.Is(err, admission.ErrDenied), errors.Is(err, onboarding.ErrDenied):
			fail(http.StatusBadRequest, "invalid host enrollment")
		default:
			h.audit("host enrollment outcome unavailable")
			fail(http.StatusServiceUnavailable, "enrollment outcome unavailable; refresh before retrying")
		}
		return
	}
	reply := map[string]any{"enrolled": true, "name": request.Name, "review_recorded": request.Review != nil}
	if request.Review != nil {
		reply["review"] = request.Review
	}
	if connected != nil {
		reply["connected_enrollment"] = map[string]any{
			"id": connected.ID, "connector_role": connected.ConnectorRole,
			"storage_pool": connected.StoragePool, "storage_driver": connected.StorageDriver,
			"placement_enabled": false, "guarded_scaling_qualified": false,
		}
	}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(reply)
}
