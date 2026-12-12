//go:build linux

package adminview

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

func TestReviewedTier2StageRequiresExactEnrollmentAndNeverRetriesUncertainStage(t *testing.T) {
	now := time.Now()
	d := strings.Repeat("a", 64)
	const request, pool = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	stages, reviews, lookups, guards := 0, 0, 0, 0
	var result garmmanagement.StagedPool
	target, _ := linkFixture()
	enrollment := target.Enrollment
	h := &Handler{management: true, guidedOnboarding: true, writeHash: sha256.Sum256([]byte("Bearer authorized"))}
	h.tier2StockStage = &tier2StockStageControl{
		target: "target-1", now: func() time.Time { return now },
		checkEnrollment: func(context.Context) (admission.Tier2LinkEnrollmentRef, error) { return enrollment, nil },
		review: func(context.Context) (tier2StockStageAttempt, error) {
			reviews++
			return tier2StockStageAttempt{
				summary: garmmanagement.Tier2StockStageSummary{
					RepositoryID: linkTestRepo, StageID: request, ProviderName: "provider", ForgeEndpoint: "forge",
					RepositoryFingerprint: d, SpecFingerprint: d, ExpiresAt: now.Add(4 * time.Second),
				},
				stage: func(ctx context.Context, guard func(context.Context) error) (garmmanagement.StagedPool, error) {
					stages++
					if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(now.Add(4*time.Second)) {
						t.Fatalf("stage exceeded review lease: %v", deadline)
					}
					guards++
					if err := guard(ctx); err != nil {
						t.Fatal(err)
					}
					return garmmanagement.StagedPool{}, errors.New("lost acknowledgement")
				},
			}, nil
		},
		receipt: func(context.Context) (garmmanagement.StagedPool, error) {
			lookups++
			return result, nil
		},
	}
	call := func(path, body, auth, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://example.test"+path, strings.NewReader(body))
		r.Header.Set("Authorization", auth)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.serveReviewedTier2StockStage(w, r)
		return w
	}
	send := func(path, body string) *httptest.ResponseRecorder {
		return call(path, body, "Bearer authorized", "https://example.test")
	}
	const targetOnly = `{"target":"target-1"}`
	for _, auth := range [][2]string{{"Bearer wrong", "https://example.test"}, {"Bearer authorized", "https://wrong.test"}, {"Bearer authorized", ""}} {
		if w := call(tier2StockStageReviewPath, targetOnly, auth[0], auth[1]); w.Code != 403 || reviews != 0 {
			t.Fatalf("unauthorized review: %d", w.Code)
		}
	}
	if w := send(tier2StockStageReviewPath, `{"target":"target-1","provider":"different"}`); w.Code != 400 || reviews != 0 {
		t.Fatalf("accepted client-supplied scope: %d", w.Code)
	}
	stale := linkToken(t, send(tier2StockStageReviewPath, targetOnly))
	enrollment.ConnectionRevision++
	if w := send(tier2StockStageConfirmPath, linkConfirmation(stale)); w.Code != 409 || stages != 0 {
		t.Fatalf("stale enrollment confirmed: %d", w.Code)
	}
	current := linkToken(t, send(tier2StockStageReviewPath, targetOnly))
	if current == stale {
		t.Fatal("fresh review did not replace token")
	}
	if w := send(tier2StockStageConfirmPath, linkConfirmation(current)); w.Code != 409 || stages != 1 || guards != 1 {
		t.Fatalf("uncertain stage not held: %d", w.Code)
	}
	if w := send(tier2StockStageConfirmPath, linkConfirmation(current)); w.Code != 409 || stages != 1 {
		t.Fatalf("confirm repeated stage: %d", w.Code)
	}
	if w := send(tier2StockStageReviewPath, targetOnly); w.Code != 409 || reviews != 2 {
		t.Fatalf("new review after spent intent: %d", w.Code)
	}
	if w := send(tier2StockStageStatusPath, targetOnly); w.Code != 409 || lookups != 1 || stages != 1 {
		t.Fatalf("status dispatched stage or overclaimed: %d", w.Code)
	}
	h.tier2StockStage.observeUnconfirmed = func(context.Context) (garmmanagement.StockStageHeldObservation, error) {
		return garmmanagement.StockStageHeldObservation{RequestID: request, PoolID: pool, RepositoryID: linkTestRepo, ProviderName: "provider", ObservedAt: now}, nil
	}
	w := send(tier2StockStageStatusPath, targetOnly)
	var held map[string]any
	if w.Code != 409 || json.Unmarshal(w.Body.Bytes(), &held) != nil || held["status"] != "unconfirmed_disabled_pool_observed" || held["pool"] != pool || held["stage_id"] != request || stages != 1 {
		t.Fatalf("unconfirmed readback lost or enabled stage: %d %s", w.Code, w.Body)
	}
	if w := send(tier2StockStageReviewPath, targetOnly); w.Code != 409 || reviews != 2 {
		t.Fatal("readback permitted a fresh stage")
	}
	// Lost response may be reconciled while enrollment has since been withdrawn.
	enrollment = admission.Tier2LinkEnrollmentRef{}
	result = garmmanagement.StagedPool{
		RequestID: request, PoolID: pool, RepositoryID: linkTestRepo, ProviderName: "provider", Generation: 1,
		DisabledReadback: true, RouteRequired: true, PoolFingerprint: d, SpecFingerprint: d,
		JournalLineage: "must-not-publish", ManagementIdentity: "must-not-publish",
	}
	w = send(tier2StockStageStatusPath, targetOnly)
	var receipt map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt["pool"] != pool ||
		receipt["status"] != "historical_disabled_stage" || strings.Contains(w.Body.String(), "must-not-publish") || stages != 1 {
		t.Fatalf("bad historical receipt: %d %s", w.Code, w.Body)
	}
}
