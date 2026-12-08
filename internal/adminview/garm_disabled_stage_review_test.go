package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

type stageReviewTestManager struct {
	testGarmManager
	present      bool
	nestedWrites bool
	calls        int
	adjustReview func(*garmmanagement.DisabledPoolStageReview)
}

func (m *stageReviewTestManager) Snapshot(ctx context.Context) (GarmOverview, error) {
	view, err := m.testGarmManager.Snapshot(ctx)
	view.Settings.WritesEnabled = m.nestedWrites
	return view, err
}

func (m *stageReviewTestManager) disabledPoolStageReviewEnabled() bool { return m.present }

func (m *stageReviewTestManager) reviewDisabledPoolStage(context.Context) (garmmanagement.DisabledPoolStageReview, error) {
	m.calls++
	review := garmmanagement.DisabledPoolStageReview{
		RequestID: "11111111-1111-4111-8111-111111111111", RepositoryID: "22222222-2222-4222-8222-222222222222",
		PoolID: "33333333-3333-4333-8333-333333333333", ProviderName: "scoped-provider",
		ForgeEndpoint: "private-forge", Protocol: "stock-disabled-repository-pool-v1",
		PoolFingerprint: strings.Repeat("a", 64), SpecFingerprint: strings.Repeat("b", 64),
		ObservedAt: time.Now().UTC().Add(-time.Second), PoolDisabled: true,
	}
	if m.adjustReview != nil {
		m.adjustReview(&review)
	}
	return review, m.err
}

func TestDisabledPoolStageReviewRequiresOptInAndReadToken(t *testing.T) {
	h, _, read := fixture(t)
	m := &stageReviewTestManager{}
	if err := h.SetGarmManager(m, false); err != nil {
		t.Fatal(err)
	}
	const route = "/admin/api/v1/garm/disabled-pool-stage-review"
	if w := request(t, h, "GET", route, read); w.Code != 404 || m.calls != 0 {
		t.Fatal("default-off path reached review")
	}
	m.present = true
	if w := request(t, h, "GET", route, strings.Repeat("b", 64)); w.Code != 401 || m.calls != 0 {
		t.Fatal("unauthenticated caller reached review")
	}
	if w := request(t, h, "POST", route, read); w.Code != 405 || m.calls != 0 || w.Header().Get("Allow") != "GET" {
		t.Fatal("write-shaped request reached review")
	}
	if w := request(t, h, "GET", route+"?pool=caller-selected", read); w.Code != 400 || m.calls != 0 {
		t.Fatal("caller selected a staging scope")
	}
	r := httptest.NewRequest("GET", "https://127.0.0.1"+route, strings.NewReader("{}"))
	r.Header.Set("Authorization", "Bearer "+read)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 || m.calls != 0 {
		t.Fatal("caller body reached review")
	}
	w = request(t, h, "GET", route, read)
	var v garmmanagement.DisabledPoolStageReview
	if w.Code != 200 || m.calls != 1 || json.Unmarshal(w.Body.Bytes(), &v) != nil || !v.PoolDisabled || v.ActivationAllowed || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("authentic read-only review unavailable", w.Code, w.Body.String())
	}
	m.err = errors.New("private source details")
	w = request(t, h, "GET", route, read)
	if w.Code != 503 || strings.Contains(w.Body.String(), "private") {
		t.Fatal("review failed open or leaked backend cause", w.Code, w.Body.String())
	}
}

func TestDisabledPoolStageReviewRejectsInvalidReceiptsAndCanceledRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		adjust func(*garmmanagement.DisabledPoolStageReview, context.CancelFunc)
	}{
		{"pool not disabled", func(v *garmmanagement.DisabledPoolStageReview, _ context.CancelFunc) { v.PoolDisabled = false }},
		{"activation allowed", func(v *garmmanagement.DisabledPoolStageReview, _ context.CancelFunc) { v.ActivationAllowed = true }},
		{"missing observation time", func(v *garmmanagement.DisabledPoolStageReview, _ context.CancelFunc) { v.ObservedAt = time.Time{} }},
		{"future observation time", func(v *garmmanagement.DisabledPoolStageReview, _ context.CancelFunc) {
			v.ObservedAt = time.Now().Add(time.Hour)
		}},
		{"canceled during read", func(_ *garmmanagement.DisabledPoolStageReview, cancel context.CancelFunc) { cancel() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, read := fixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			m := &stageReviewTestManager{present: true, adjustReview: func(v *garmmanagement.DisabledPoolStageReview) {
				tc.adjust(v, cancel)
			}}
			if err := h.SetGarmManager(m, false); err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "https://127.0.0.1/admin/api/v1/garm/disabled-pool-stage-review", nil).WithContext(ctx)
			r.Header.Set("Authorization", "Bearer "+read)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 503 || m.calls != 1 || w.Header().Get("Cache-Control") != "no-store" ||
				!strings.Contains(w.Body.String(), "exact disabled-pool stage not verified") ||
				strings.Contains(w.Body.String(), "private-forge") || strings.Contains(w.Body.String(), "request_id") {
				t.Fatalf("invalid receipt did not fail closed: status=%d calls=%d body=%s", w.Code, m.calls, w.Body.String())
			}
		})
	}
}

func TestDisabledPoolStageOverviewUsesExactRouteAvailability(t *testing.T) {
	for _, tc := range []struct {
		name    string
		present bool
		writes  bool
		want    bool
	}{
		{"unconfigured", false, false, false},
		{"configured read", true, false, true},
		{"writer enabled", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, read := fixture(t)
			m := &stageReviewTestManager{present: tc.present}
			if err := h.SetGarmManager(m, false); err != nil {
				t.Fatal(err)
			}
			h.garmWrites = tc.writes
			overview := request(t, h, "GET", "/admin/api/v1/garm", read)
			var fields map[string]json.RawMessage
			if overview.Code != 200 || json.Unmarshal(overview.Body.Bytes(), &fields) != nil {
				t.Fatalf("bad overview: %d %s", overview.Code, overview.Body.String())
			}
			field, advertised := fields["disabled_pool_stage_review_available"]
			if advertised != tc.want || advertised && string(field) != "true" || m.calls != 0 {
				t.Fatal("overview availability failed closed or invoked review", fields, m.calls)
			}
			review := request(t, h, "GET", "/admin/api/v1/garm/disabled-pool-stage-review", read)
			if got := review.Code == 200; got != tc.want {
				t.Fatal("advertisement and route gates disagree", review.Code, review.Body.String())
			}
		})
	}
}

func TestDisabledPoolStageOverviewOmitsCapabilityForNestedWriter(t *testing.T) {
	h, _, read := fixture(t)
	m := &stageReviewTestManager{present: true, nestedWrites: true}
	if err := h.SetGarmManager(m, false); err != nil {
		t.Fatal(err)
	}
	overview := request(t, h, "GET", "/admin/api/v1/garm", read)
	var got GarmOverview
	if overview.Code != 200 || json.Unmarshal(overview.Body.Bytes(), &got) != nil ||
		got.DisabledPoolStageReviewAvailable || !got.Settings.WritesEnabled || m.calls != 0 {
		t.Fatalf("nested writer should hide only the review capability: %d %s", overview.Code, overview.Body.String())
	}
}
