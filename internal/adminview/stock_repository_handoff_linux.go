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
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

const stockRepositoryHandoffPath = "/admin/api/v1/incus-setup/repository-handoff/"

type stockRepositoryHandoffControl struct {
	target  string
	handoff *garmmanagement.StockRepositoryHandoff
	stager  *garmmanagement.ReviewedTier2StockStager
	pin     admission.Tier2StockStageTargetPin
	mu      sync.Mutex
	token   string
	expires time.Time
}

func (h *Handler) ConfigureStockRepositoryHandoff(target string, pin admission.Tier2StockStageTargetPin, handoff *garmmanagement.StockRepositoryHandoff, stager *garmmanagement.ReviewedTier2StockStager) error {
	if h == nil || !h.management || !h.guidedOnboarding || (h.stockRepositoryHandoff != nil || len(h.stockScopes) > 0) ||
		!admission.ValidOnboardingProfileID(target) || !pin.Valid() || handoff == nil || stager == nil {
		return ErrConfiguration
	}
	h.stockRepositoryHandoff = &stockRepositoryHandoffControl{target: target, handoff: handoff, stager: stager, pin: pin}
	return nil
}

func (h *Handler) serveStockRepositoryHandoff(w http.ResponseWriter, r *http.Request) {
	c := h.stockRepositoryHandoff
	action := strings.TrimPrefix(r.URL.Path, stockRepositoryHandoffPath)
	if (c == nil && len(h.stockScopes) == 0) || !h.management || !h.guidedOnboarding || (action != "review" && action != "confirm" && action != "status") {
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
	confirm := action == "confirm"
	if err != nil || !uniqueJSON(body) || json.Unmarshal(body, &exact) != nil || json.Unmarshal(body, &in) != nil ||
		exact["target"] == nil || !admission.ValidOnboardingProfileID(in.Target) ||
		!stockSelectionValid(exact, in.RepositoryID, len(h.stockScopes) > 0, confirm) ||
		(confirm && (exact["review_token"] == nil || exact["confirm"] == nil || !in.Confirm || !tier2LinkDigest(in.Token))) {
		tier2LinkError(w, 400, "invalid_request")
		return
	}
	if len(h.stockScopes) > 0 {
		c = h.stockScopeForTarget(in.RepositoryID, in.Target).handoff
	}
	if c == nil || in.Target != c.target {
		tier2LinkError(w, 404, "unavailable")
		return
	}
	if !c.mu.TryLock() {
		tier2LinkError(w, 409, "operation_in_progress")
		return
	}
	defer c.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), tier2LinkageOperation)
	defer cancel()
	response := struct {
		garmmanagement.StockRepositoryHandoffView
		Target      string     `json:"target"`
		ReviewToken string     `json:"review_token,omitempty"`
		ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	}{Target: c.target}

	switch action {
	case "review":
		c.token = ""
		view, err := c.handoff.Review(ctx)
		var entropy [32]byte
		if err != nil {
			tier2LinkError(w, 409, "native_registration_unverified")
			return
		}
		if _, err := rand.Read(entropy[:]); err != nil {
			tier2LinkError(w, 503, "review_unavailable")
			return
		}
		c.token, c.expires = hex.EncodeToString(entropy[:]), time.Now().UTC().Add(tier2LinkageTTL)
		expiry := c.expires
		response.StockRepositoryHandoffView, response.ReviewToken, response.ExpiresAt = view, c.token, &expiry
	case "confirm":
		if !time.Now().Before(c.expires) || !tier2LinkMatches(in.Token, c.token) {
			tier2LinkError(w, 409, "fresh_exact_review_required")
			return
		}
		c.token = ""
		confirmCtx, stop := context.WithDeadline(ctx, c.expires)
		defer stop()
		response.StockRepositoryHandoffView, err = c.handoff.Confirm(confirmCtx)
		if err != nil {
			tier2LinkError(w, 409, "link_unverified_read_status")
			return
		}
	case "status":
		response.StockRepositoryHandoffView, err = c.handoff.Status(ctx)
		if err != nil {
			tier2LinkError(w, 409, "link_unverified")
			return
		}
	}
	if response.RepositoryID != c.handoff.RepositoryID() {
		tier2LinkError(w, 409, "scope_mismatch")
		return
	}
	tier2LinkRespond(w, 200, response)
}
