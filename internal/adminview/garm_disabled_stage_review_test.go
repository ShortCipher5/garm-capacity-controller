package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

type stageReviewTestManager struct {
	testGarmManager
	present bool
	calls   int
}

func (m *stageReviewTestManager) disabledPoolStageReviewEnabled() bool { return m.present }

func (m *stageReviewTestManager) reviewDisabledPoolStage(context.Context) (garmmanagement.DisabledPoolStageReview, error) {
	m.calls++
	return garmmanagement.DisabledPoolStageReview{PoolDisabled: true}, m.err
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
