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

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestReviewedDormantGroupIsSeparateExactAndHistorical(t *testing.T) {
	now := time.Now().Add(-tier2LinkageTTL + 4*time.Second)
	target, b := linkFixture()
	scope := GuidedDormantLinkageScope{
		TargetID: target.ID, HostID: target.Enrollment.HostID, ConnectionID: target.Enrollment.ConnectionID, Project: target.Project,
		GroupID: target.GroupID, Actor: target.Actor, Provider: target.Provider, GroupRevision: target.GroupRevision,
	}
	input := admission.Tier2DormantGroupMembershipRequest{
		Link: admission.Tier2DormantPoolLinkRequest{
			RequestID: "11111111-1111-4111-8111-111111111111", Actor: scope.Actor, GroupID: scope.GroupID, GroupPolicyRevision: 7,
			Enrollment: target.Enrollment, Stock: b.pins,
		}, ExpectedGroupRevision: 11, ExpectedProject: scope.Project,
	}
	reads, reviews, commits := 0, 0, 0
	var historical admission.Tier2DormantGroupMembership
	h := &Handler{management: true, guidedOnboarding: true, writeHash: sha256.Sum256([]byte("Bearer authorized"))}
	install := func() {
		h.tier2DormantGroup = &tier2DormantGroupControl{
			scope: scope, now: func() time.Time { return now },
			resolve: func(context.Context) (tier2DormantGroupReview, error) {
				reviews++
				return tier2DormantGroupReview{input: input, stage: func(ctx context.Context) (admission.Tier2DormantGroupMembership, error) {
					if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(now.Add(tier2LinkageTTL)) {
						t.Fatalf("commit exceeded review lease: %v", deadline)
					}
					commits++
					historical = admission.Tier2DormantGroupMembership{Request: input, RecordedAt: now, AuditSequence: 2}
					return historical, nil
				}}, nil
			},
			receipt: func(context.Context) (admission.Tier2DormantGroupMembership, bool, error) {
				reads++
				return historical, historical.AuditSequence != 0, nil
			},
		}
	}
	install()
	call := func(path, body, auth, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://example.test"+path, strings.NewReader(body))
		r.Header.Set("Authorization", auth)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.serveReviewedTier2DormantGroup(w, r)
		return w
	}
	send := func(path, body string) *httptest.ResponseRecorder {
		return call(path, body, "Bearer authorized", "https://example.test")
	}
	const targetOnly = `{"target":"target-1"}`
	if w := call(tier2GroupReviewPath, targetOnly, "Bearer authorized", "https://other.test"); w.Code != 403 || reviews != 0 {
		t.Fatalf("cross-origin review: %d", w.Code)
	}
	if w := send(tier2GroupReviewPath, `{"target":"target-1","group_policy_revision":17}`); w.Code != 400 || reviews != 0 {
		t.Fatalf("took authority from request: %d", w.Code)
	}
	review := send(tier2GroupReviewPath, targetOnly)
	token := linkToken(t, review)
	var plan map[string]any
	if err := json.Unmarshal(review.Body.Bytes(), &plan); err != nil || plan["status"] != "reviewed_inactive_group_only" ||
		plan["group_policy_revision"] != float64(11) || plan["activation_allowed"] != false || strings.Contains(review.Body.String(), "sensitive-source") {
		t.Fatalf("bad dormant review: %s", review.Body)
	}
	if w := send(tier2GroupConfirmPath, linkConfirmation(token)); w.Code != 200 || commits != 1 {
		t.Fatalf("stage refused: %d %s", w.Code, w.Body)
	}
	if w := send(tier2GroupConfirmPath, linkConfirmation(token)); w.Code != 409 || commits != 1 {
		t.Fatalf("consumed token replayed: %d", w.Code)
	}
	install()
	input.ExpectedGroupRevision++
	w := send(tier2GroupStatusPath, targetOnly)
	var history map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &history); err != nil || w.Code != 200 || history["group_policy_revision"] != float64(11) ||
		history["status"] != "historical_inactive_group_stage" || history["activation_allowed"] != false || commits != 1 || reads != 1 || reviews != 1 {
		t.Fatalf("status used a current review instead of historical receipt: %d %s", w.Code, w.Body)
	}
}
