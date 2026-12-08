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

type repositoryPreactivationFixture struct {
	testGarmManager
	enabled bool
	calls   int
	result  garmmanagement.RepositoryPreactivationReview
}

func (m *repositoryPreactivationFixture) repositoryPreactivationEnabled() bool { return m.enabled }
func (m *repositoryPreactivationFixture) reviewRepositoryPreactivation(context.Context) (garmmanagement.RepositoryPreactivationReview, error) {
	m.calls++
	return m.result, m.err
}

func TestRepositoryPreactivationReadOnlyRoute(t *testing.T) {
	h, _, read := fixture(t)
	m := &repositoryPreactivationFixture{}
	if err := h.SetGarmManager(m, false); err != nil {
		t.Fatal(err)
	}
	const route = "/admin/api/v1/garm/repository-preactivation-review"
	refused := func(method, path, token string, code int) {
		t.Helper()
		before := m.calls
		w := request(t, h, method, path, token)
		if w.Code != code || m.calls != before {
			t.Fatalf("%s %s = %d; calls %d -> %d", method, path, w.Code, before, m.calls)
		}
	}
	refused("GET", route, read, 404)
	m.enabled = true
	refused("POST", route, read, 405)
	refused("GET", route, strings.Repeat("b", 64), 401)
	refused("GET", route+"?pool=other", read, 400)
	refused("GET", route+"?", read, 400)
	refused("GET", strings.Replace(route, "review", "%72eview", 1), read, 400)
	r := httptest.NewRequest("GET", "https://127.0.0.1"+route, strings.NewReader("{}"))
	r.Header.Set("Authorization", "Bearer "+read)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 || m.calls != 0 {
		t.Fatal("caller input reached configured review")
	}
	h.garmWrites = true
	refused("GET", route, read, 404)
	h.garmWrites = false

	m.result = garmmanagement.RepositoryPreactivationReview{RegistrationAcknowledged: true, PoolDisabled: true, PoolObservedAt: time.Now().UTC()}
	w = request(t, h, "GET", route, read)
	var result map[string]any
	if w.Code != 200 || m.calls != 1 || w.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result) != 4 ||
		result["registration_acknowledged"] != true || result["pool_disabled"] != true || result["activation_allowed"] != false ||
		result["pool_observed_at"] == nil {
		t.Fatalf("unexpected review response: %d %d %s", w.Code, m.calls, w.Body.String())
	}
	m.result.ActivationAllowed = true
	if w := request(t, h, "GET", route, read); w.Code != 503 || strings.Contains(w.Body.String(), "activation_allowed") {
		t.Fatal("impossible write claim returned a successful read", w.Code, w.Body.String())
	}
	m.err = errors.New("fixture private backend details")
	if w := request(t, h, "GET", route, read); w.Code != 503 || strings.Contains(w.Body.String(), "private") {
		t.Fatal("backend details leaked", w.Code, w.Body.String())
	}
}
