package adminview

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

type repositoryIdentityFixture struct{ calls int }

func (f *repositoryIdentityFixture) Review(context.Context) (demandrepair.RepositoryIdentity, error) {
	f.calls++
	return demandrepair.RepositoryIdentity{ID: 9007199254740993, OwnerID: 99, Host: "github.example", Owner: "team", Name: "repo", SourceID: strings.Repeat("e", 64), ObservedAt: time.Now()}, nil
}

func TestRepositoryIdentityReviewRequiresReadAuthenticationAndFrozenScope(t *testing.T) {
	h, _, token := fixture(t)
	const path = "/admin/api/v1/repository-identity-review"
	if w := request(t, h, "GET", path, token); w.Code != 404 {
		t.Fatal("unexpected dependency when feature absent", w.Code)
	}
	v := &repositoryIdentityFixture{}
	if err := h.SetRepositoryIdentityReader(v); err != nil || h.SetRepositoryIdentityReader(v) == nil {
		t.Fatal("invalid source binding", err)
	}
	if w := request(t, h, "GET", path, ""); w.Code != 401 {
		t.Fatal("missing read token was accepted", w.Code)
	}
	if w := request(t, h, "POST", path, token); w.Code != 405 {
		t.Fatal("mutation was accepted", w.Code)
	}
	if w := request(t, h, "GET", path+"?slug=arbitrary", token); w.Code != 400 {
		t.Fatal("untrusted scope was accepted", w.Code)
	}
	r := httptest.NewRequest("GET", "https://127.0.0.1"+path, strings.NewReader("{}"))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 || v.calls != 0 {
		t.Fatal("untrusted request reached identity reader", w.Code, v.calls)
	}
	w = request(t, h, "GET", path, token)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || v.calls != 1 ||
		!strings.Contains(w.Body.String(), `"github_id":"9007199254740993"`) ||
		!strings.Contains(w.Body.String(), `"garm_binding_verified":false`) ||
		!strings.Contains(w.Body.String(), `"activation_allowed":false`) {
		t.Fatal("exact positive receipt lost scope or implied write authority", w.Code, w.Body.String())
	}
}
