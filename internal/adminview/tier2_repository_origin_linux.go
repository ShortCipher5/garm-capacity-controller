//go:build linux

package adminview

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

const (
	tier2RepoOriginReviewPath  = "/admin/api/v1/incus-setup/repository-origin/review"
	tier2RepoOriginConfirmPath = "/admin/api/v1/incus-setup/repository-origin/confirm"
	tier2RepoOriginStatusPath  = "/admin/api/v1/incus-setup/repository-origin/status"
)

type tier2RepoOriginControl struct {
	target    string
	review    func(context.Context) (garmmanagement.Tier2RepositoryOriginReview, error)
	register  func(context.Context, garmmanagement.Tier2RepositoryOriginReview) (garmmanagement.Tier2RepositoryOriginReceipt, error)
	recover   func(context.Context) (garmmanagement.Tier2RepositoryOriginReceipt, error)
	now       func() time.Time
	mu        sync.Mutex
	token     string
	expires   time.Time
	pending   garmmanagement.Tier2RepositoryOriginReview
	attempted bool
}

// ConfigureReviewedTier2RepositoryOrigin mounts the optional default-off new
// repository origination lane for a compatible origin-acknowledgment server.
// Against stock GARM v0.2.2 it fails closed with 501 and preserves manual
// stock administration; it never accepts browser slugs or pasted UUIDs.
func (h *Handler) ConfigureReviewedTier2RepositoryOrigin(target string, registrar *garmmanagement.ReviewedRepositoryOriginRegistrar) error {
	if h == nil || !h.management || !h.guidedOnboarding || h.garmWrites || h.tier2RepoOrigin != nil ||
		!admission.ValidOnboardingProfileID(target) || registrar == nil {
		return ErrConfiguration
	}
	h.tier2RepoOrigin = &tier2RepoOriginControl{
		target:   target,
		review:   registrar.Review,
		register: registrar.Register,
		recover:  registrar.RecoverReceipt,
		now:      time.Now,
	}
	return nil
}

func (h *Handler) serveReviewedTier2RepositoryOrigin(w http.ResponseWriter, r *http.Request) {
	c := h.tier2RepoOrigin
	if c == nil || !h.management || !h.guidedOnboarding || h.garmWrites {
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
	confirm := r.URL.Path == tier2RepoOriginConfirmPath
	if err != nil || !uniqueJSON(body) || json.Unmarshal(body, &exact) != nil || json.Unmarshal(body, &in) != nil ||
		exact["target"] == nil || !admission.ValidOnboardingProfileID(in.Target) ||
		(!confirm && len(exact) != 1) ||
		(confirm && (len(exact) != 3 || exact["review_token"] == nil || exact["confirm"] == nil || !in.Confirm || !tier2LinkDigest(in.Token))) {
		tier2LinkError(w, 400, "invalid_request")
		return
	}
	if in.Target != c.target {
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

	switch r.URL.Path {
	case tier2RepoOriginStatusPath:
		rec, err := c.recover(ctx)
		if errors.Is(err, garmapi.ErrOriginCapabilityUnsupported) {
			tier2LinkError(w, 501, "unsupported_stock_garm_origin_capability")
			return
		}
		if err != nil || !rec.MatchingReadbackObserved {
			tier2LinkError(w, 409, "no_verified_receipt_hold")
			return
		}
		tier2LinkRespond(w, 200, map[string]any{
			"target":            c.target,
			"origin_request_id": rec.OriginRequestID,
			"repository_id":     rec.RepositoryID,
			"github_id":         rec.GitHubID,
			"github_owner_id":   rec.GitHubOwnerID,
			"owner":             rec.Owner,
			"name":              rec.Name,
			"forge_endpoint":    rec.ForgeEndpoint,
			"status":            "confirmed_original_acknowledgment",
		})
	case tier2RepoOriginReviewPath:
		if c.attempted {
			tier2LinkError(w, 409, "read_status_only")
			return
		}
		c.token, c.pending = "", garmmanagement.Tier2RepositoryOriginReview{}
		rev, err := c.review(ctx)
		if errors.Is(err, garmapi.ErrOriginCapabilityUnsupported) {
			tier2LinkError(w, 501, "unsupported_stock_garm_origin_capability")
			return
		}
		if err != nil {
			tier2LinkError(w, 503, "origin_review_unavailable")
			return
		}
		var entropy [32]byte
		if _, err := rand.Read(entropy[:]); err != nil {
			tier2LinkError(w, 503, "origin_review_unavailable")
			return
		}
		s := rev.Summary()
		c.token, c.pending, c.expires = hex.EncodeToString(entropy[:]), rev, s.ExpiresAt
		tier2LinkRespond(w, 200, map[string]any{
			"target":              c.target,
			"review_token":        c.token,
			"expires_at":          c.expires.UTC(),
			"origin_request_id":   s.OriginRequestID,
			"github_host":         s.GitHubHost,
			"github_id":           s.GitHubID,
			"github_owner_id":     s.GitHubOwnerID,
			"owner":               s.Owner,
			"name":                s.Name,
			"credential_name":     s.CredentialName,
			"credential_id":       s.CredentialID,
			"credential_revision": s.CredentialRevision,
			"forge_endpoint":      s.ForgeEndpoint,
			"status":              "reviewed_dormant_origin",
		})
	case tier2RepoOriginConfirmPath:
		if c.attempted || !c.now().Before(c.expires) || !tier2LinkMatches(in.Token, c.token) {
			tier2LinkError(w, 409, "fresh_exact_review_required_or_read_status")
			return
		}
		pending := c.pending
		c.attempted = true
		c.token, c.pending = "", garmmanagement.Tier2RepositoryOriginReview{}
		rec, err := c.register(ctx, pending)
		if errors.Is(err, garmapi.ErrOriginCapabilityUnsupported) {
			tier2LinkError(w, 501, "unsupported_stock_garm_origin_capability")
			return
		}
		if errors.Is(err, garmapi.ErrOriginConflict) {
			tier2LinkError(w, 409, "origin_conflict")
			return
		}
		if err != nil || !rec.MatchingReadbackObserved {
			tier2LinkError(w, 409, "no_verified_receipt_hold")
			return
		}
		tier2LinkRespond(w, 200, map[string]any{
			"target":            c.target,
			"origin_request_id": rec.OriginRequestID,
			"repository_id":     rec.RepositoryID,
			"github_id":         rec.GitHubID,
			"github_owner_id":   rec.GitHubOwnerID,
			"owner":             rec.Owner,
			"name":              rec.Name,
			"forge_endpoint":    rec.ForgeEndpoint,
			"status":            "confirmed_original_acknowledgment",
		})
	default:
		tier2LinkError(w, 404, "unavailable")
	}
}
