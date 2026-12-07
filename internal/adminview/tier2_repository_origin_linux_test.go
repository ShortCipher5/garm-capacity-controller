//go:build linux

package adminview

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

func TestReviewedTier2RepositoryOriginFailsClosedOnStockGARMAndRejectsPastedUUID(t *testing.T) {
	now := time.Now()
	h := &Handler{management: true, guidedOnboarding: true, writeHash: sha256.Sum256([]byte("Bearer authorized"))}
	h.tier2RepoOrigin = &tier2RepoOriginControl{
		target: "target-1",
		now:    func() time.Time { return now },
		review: func(context.Context) (garmmanagement.Tier2RepositoryOriginReview, error) {
			return garmmanagement.Tier2RepositoryOriginReview{}, garmapi.ErrOriginCapabilityUnsupported
		},
		register: func(context.Context, garmmanagement.Tier2RepositoryOriginReview) (garmmanagement.Tier2RepositoryOriginReceipt, error) {
			t.Fatal("stock GARM must not reach register")
			return garmmanagement.Tier2RepositoryOriginReceipt{}, nil
		},
		recover: func(context.Context) (garmmanagement.Tier2RepositoryOriginReceipt, error) {
			return garmmanagement.Tier2RepositoryOriginReceipt{}, garmapi.ErrOriginCapabilityUnsupported
		},
	}

	call := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://example.test"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer authorized")
		r.Header.Set("Origin", "https://example.test")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.serveReviewedTier2RepositoryOrigin(w, r)
		return w
	}

	// Browser-supplied slug or pasted UUID is rejected at strict request boundary.
	if w := call(tier2RepoOriginReviewPath, `{"target":"target-1","repository_id":"11111111-2222-4333-8444-555555555555"}`); w.Code != 400 {
		t.Fatalf("expected 400 rejecting pasted UUID, got %d %s", w.Code, w.Body.String())
	}
	if w := call(tier2RepoOriginReviewPath, `{"target":"target-1","slug":"org/repo"}`); w.Code != 400 {
		t.Fatalf("expected 400 rejecting slug, got %d %s", w.Code, w.Body.String())
	}

	// Stock GARM v0.2.2 returns 501 unsupported_stock_garm_origin_capability on both review and status.
	w := call(tier2RepoOriginReviewPath, `{"target":"target-1"}`)
	if w.Code != 501 || !strings.Contains(w.Body.String(), "unsupported_stock_garm_origin_capability") {
		t.Fatalf("expected 501 unsupported_stock_garm_origin_capability, got %d %s", w.Code, w.Body.String())
	}
	w = call(tier2RepoOriginStatusPath, `{"target":"target-1"}`)
	if w.Code != 501 || !strings.Contains(w.Body.String(), "unsupported_stock_garm_origin_capability") {
		t.Fatalf("expected 501 on status for stock GARM, got %d %s", w.Code, w.Body.String())
	}

	// Compatible server review -> confirm -> status round-trip.
	const wantRepo = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	const wantReq = "11111111-2222-4333-8444-555555555555"
	var dummyReview garmmanagement.Tier2RepositoryOriginReview
	h.tier2RepoOrigin = &tier2RepoOriginControl{
		target: "target-1",
		now:    func() time.Time { return now },
		review: func(context.Context) (garmmanagement.Tier2RepositoryOriginReview, error) {
			return dummyReview, nil
		},
		register: func(context.Context, garmmanagement.Tier2RepositoryOriginReview) (garmmanagement.Tier2RepositoryOriginReceipt, error) {
			return garmmanagement.Tier2RepositoryOriginReceipt{
				OriginRequestID: wantReq, RepositoryID: wantRepo, GitHubID: 4242, GitHubOwnerID: 99,
				Owner: "org", Name: "repo", ForgeEndpoint: "github", MatchingReadbackObserved: true,
			}, nil
		},
		recover: func(context.Context) (garmmanagement.Tier2RepositoryOriginReceipt, error) {
			return garmmanagement.Tier2RepositoryOriginReceipt{
				OriginRequestID: wantReq, RepositoryID: wantRepo, GitHubID: 4242, GitHubOwnerID: 99,
				Owner: "org", Name: "repo", ForgeEndpoint: "github", MatchingReadbackObserved: true,
			}, nil
		},
	}
	w = call(tier2RepoOriginReviewPath, `{"target":"target-1"}`)
	if w.Code != 200 {
		t.Fatalf("review failed: %d %s", w.Code, w.Body.String())
	}
	var reviewed struct {
		ReviewToken string `json:"review_token"`
	}
	if json.Unmarshal(w.Body.Bytes(), &reviewed) != nil || reviewed.ReviewToken == "" {
		t.Fatalf("missing review token: %s", w.Body.String())
	}
	// Set review expiry slightly in future since zero dummyReview has zero ExpiresAt.
	h.tier2RepoOrigin.expires = now.Add(time.Minute)
	w = call(tier2RepoOriginConfirmPath, `{"target":"target-1","review_token":"`+reviewed.ReviewToken+`","confirm":true}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), wantRepo) {
		t.Fatalf("confirm failed: %d %s", w.Code, w.Body.String())
	}
	// Second confirm must refuse (one-attempt spend).
	if w := call(tier2RepoOriginConfirmPath, `{"target":"target-1","review_token":"`+reviewed.ReviewToken+`","confirm":true}`); w.Code != 409 {
		t.Fatalf("expected 409 on replay confirm, got %d", w.Code)
	}
	// Status read-only recovery returns confirmed acknowledgment.
	w = call(tier2RepoOriginStatusPath, `{"target":"target-1"}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "confirmed_original_acknowledgment") {
		t.Fatalf("status failed: %d %s", w.Code, w.Body.String())
	}
}
