package adminview

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// serveHostLifecycle exposes a read-only lifecycle, charge, link, identity,
// and decommission-readiness summary for one configured host.
func (h *Handler) serveHostLifecycle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, message string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		fail(http.StatusMethodNotAllowed, "GET required")
		return
	}
	values := r.Header.Values("Authorization")
	var presented [32]byte
	if len(values) == 1 {
		presented = sha256.Sum256([]byte(values[0]))
	}
	if len(values) != 1 || subtle.ConstantTimeCompare(h.tokenHash[:], presented[:]) != 1 {
		h.audit("admin authentication rejected")
		fail(http.StatusUnauthorized, "read token rejected")
		return
	}
	hostID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/admin/api/v1/hosts/"), "/lifecycle")
	if hostID == "" || strings.Contains(hostID, "/") || len(hostID) > 256 {
		fail(http.StatusNotFound, "server not found")
		return
	}
	summary, err := h.store.ReadHostLifecycle(r.Context(), hostID, h.provision || h.fleetPolicyGeneration > 0)
	switch {
	case errors.Is(err, admission.ErrDenied):
		fail(http.StatusNotFound, "server not found")
	case err != nil:
		h.audit("host lifecycle unavailable")
		fail(http.StatusServiceUnavailable, "host lifecycle unavailable")
	default:
		_ = json.NewEncoder(w).Encode(summary)
	}
}
