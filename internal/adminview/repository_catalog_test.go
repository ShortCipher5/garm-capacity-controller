package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/githubappcatalog"
)

type catalogFixture struct {
	rows      []githubappcatalog.Repository
	review    githubappcatalog.RepositoryReview
	err       error
	listCalls int
	reviewed  []int64
	bounded   bool
}

func (f *catalogFixture) List(ctx context.Context) ([]githubappcatalog.Repository, error) {
	f.listCalls++
	d, ok := ctx.Deadline()
	f.bounded = ok && time.Until(d) <= repositoryCatalogTimeout
	return f.rows, f.err
}

func (f *catalogFixture) Review(ctx context.Context, id int64) (githubappcatalog.RepositoryReview, error) {
	f.reviewed = append(f.reviewed, id)
	d, ok := ctx.Deadline()
	f.bounded = ok && time.Until(d) <= repositoryCatalogTimeout
	return f.review, f.err
}

func TestRepositoryCatalogAdminReadOnlyAndExactID(t *testing.T) {
	h, store, token := fixture(t)
	if w := request(t, h, http.MethodGet, repositoryCatalogPath, token); w.Code != 404 {
		t.Fatal("route enabled by default")
	}
	overviewPath := "/admin/api/v1/overview"
	if w := request(t, h, http.MethodGet, overviewPath, token); w.Code != 200 || strings.Contains(w.Body.String(), "repository_catalog_available") {
		t.Fatal("overview advertised a missing source")
	}
	row := githubappcatalog.Repository{ID: 9223372036854775807, OwnerID: 204, Owner: "selected", Name: "repo"}
	source := &catalogFixture{rows: []githubappcatalog.Repository{row}, review: githubappcatalog.RepositoryReview{Repository: row, Disabled: true}}
	if err := h.SetRepositoryCatalog(source, 204); err != nil {
		t.Fatal(err)
	}
	if err := h.SetRepositoryCatalog(source, 205); err == nil {
		t.Fatal("running source scope silently replaced")
	}
	if w := request(t, h, http.MethodGet, overviewPath, token); w.Code != 200 || !strings.Contains(w.Body.String(), `"repository_catalog_available":true`) {
		t.Fatal("expected explicit authenticated capability")
	}
	before, err := store.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	writeToken := strings.Repeat("b", 64)
	if err := h.EnableManagement(writeToken); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, token string
		status              int
	}{
		{http.MethodGet, repositoryCatalogPath, "", 401},
		{http.MethodGet, repositoryCatalogPath, writeToken, 401},
		{http.MethodPost, repositoryCatalogPath, token, 405},
		{http.MethodDelete, repositoryCatalogPath + "/9223372036854775807", writeToken, 405},
		{http.MethodGet, repositoryCatalogPath + "/00", token, 404},
		{http.MethodGet, repositoryCatalogPath + "/+8", token, 404},
		{http.MethodGet, repositoryCatalogPath + "/%38", token, 400},
		{http.MethodGet, repositoryCatalogPath + "?token=synthetic", token, 400},
		{http.MethodGet, repositoryCatalogPath + "?", token, 400},
	} {
		w := request(t, h, tc.method, tc.path, tc.token)
		if w.Code != tc.status {
			t.Fatalf("unexpected status on defensive route case: %s %s %d", tc.method, tc.path, w.Code)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "https://127.0.0.1"+repositoryCatalogPath, nil)
	r.Header.Add("Authorization", "Bearer "+token)
	r.Header.Add("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 || source.listCalls != 0 || len(source.reviewed) != 0 {
		t.Fatal("unauthorized or malformed request used catalog")
	}
	list := request(t, h, http.MethodGet, repositoryCatalogPath, token)
	var listed repositoryCatalogList
	if list.Code != 200 || list.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(list.Body.Bytes(), &listed) != nil || listed.RegistrationAvailable ||
		len(listed.Repositories) != 1 || listed.Repositories[0].ID != "9223372036854775807" ||
		source.listCalls != 1 || !source.bounded {
		t.Fatal("list did not return bounded sanitized read-only data")
	}
	detail := request(t, h, http.MethodGet, repositoryCatalogPath+"/9223372036854775807", token)
	var review repositoryCatalogReview
	if detail.Code != 200 || json.Unmarshal(detail.Body.Bytes(), &review) != nil || review.Repository != listed.Repositories[0] ||
		!review.Disabled || review.RegistrationAvailable || len(source.reviewed) != 1 || source.reviewed[0] != row.ID ||
		!source.bounded {
		t.Fatal("detail did not recheck exact ID with bounded read")
	}
	after, err := store.Snapshot(context.Background())
	if err != nil || len(after.Audit) != len(before.Audit) || before.Epoch != after.Epoch {
		t.Fatal("catalog read changed ledger")
	}
}

func TestRepositoryCatalogWithholdsFailedOrForeignResults(t *testing.T) {
	h, _, token := fixture(t)
	source := &catalogFixture{err: errors.New("synthetic raw upstream error")}
	if err := h.SetRepositoryCatalog(source, 204); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{repositoryCatalogPath, repositoryCatalogPath + "/13"} {
		w := request(t, h, http.MethodGet, path, token)
		if w.Code != 503 || strings.Contains(w.Body.String(), "synthetic") {
			t.Fatal("upstream error exposed")
		}
	}
	source.err = nil
	source.rows = []githubappcatalog.Repository{{ID: 13, OwnerID: 205, Owner: "foreign", Name: "repo"}}
	source.review = githubappcatalog.RepositoryReview{Repository: githubappcatalog.Repository{ID: 14, OwnerID: 204, Owner: "selected", Name: "other"}}
	for _, path := range []string{repositoryCatalogPath, repositoryCatalogPath + "/13"} {
		w := request(t, h, http.MethodGet, path, token)
		if w.Code != 503 || w.Body.Len() != 0 {
			t.Fatal("unverified identity leaked into read view")
		}
	}
	source.rows = make([]githubappcatalog.Repository, maxRepositoryCatalogRows+1)
	if w := request(t, h, http.MethodGet, repositoryCatalogPath, token); w.Code != 503 {
		t.Fatal("oversized list returned")
	}
}
