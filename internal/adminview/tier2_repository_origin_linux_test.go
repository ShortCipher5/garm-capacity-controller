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
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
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

	// Verify GET /admin/api/v1/incus-setup advertises repository_origin_target for the exact pinned target only.
	fullHandler, store, _ := fixture(t)
	if err := store.InitializeIncusSetup(context.Background()); err != nil {
		t.Fatal(err)
	}
	cred := strings.Repeat("e", 64)
	plan := bootstrapFixture(t).Plan
	target := incussetup.Target{Address: plan.Address, Port: plan.Port, User: plan.AdminUser, HostKey: plan.HostKey, AdminFingerprint: plan.AdminKeyFingerprint}
	stop, err := fullHandler.SetIncusSetup(map[string]IncusSetupTarget{
		"target-1": {Target: target, Execute: func(context.Context, *incussetup.Report) (incussetup.Report, error) {
			return incussetup.Report{}, nil
		}},
		"target-2": {Target: target, Execute: func(context.Context, *incussetup.Report) (incussetup.Report, error) {
			return incussetup.Report{}, nil
		}},
	}, cred)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	fullHandler.tier2RepoOrigin = &tier2RepoOriginControl{target: "target-1", now: time.Now}
	getReq := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/incus-setup", nil)
	getReq.Header.Set("Authorization", "Bearer "+cred)
	getW := httptest.NewRecorder()
	fullHandler.ServeHTTP(getW, getReq)
	if getW.Code != 200 {
		t.Fatalf("list targets failed: %d %s", getW.Code, getW.Body.String())
	}
	var listed struct {
		Targets []map[string]any `json:"targets"`
	}
	if err := json.Unmarshal(getW.Body.Bytes(), &listed); err != nil || len(listed.Targets) != 2 {
		t.Fatalf("unexpected target list: %v %s", err, getW.Body.String())
	}
	if listed.Targets[0]["repository_origin_target"] != "target-1" {
		t.Fatalf("target-1 missing repository_origin_target: %+v", listed.Targets[0])
	}
	if _, leaked := listed.Targets[1]["repository_origin_target"]; leaked {
		t.Fatalf("target-2 unexpectedly advertised repository_origin_target: %+v", listed.Targets[1])
	}
}
