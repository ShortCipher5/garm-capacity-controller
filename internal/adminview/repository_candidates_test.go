package adminview

import (
	"context"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"strings"
	"testing"
)

type testInstallationReader struct {
	calls int
	fail  bool
}

func (f *testInstallationReader) List(context.Context) ([]demandrepair.InstallationRepository, error) {
	f.calls++
	if f.fail {
		return nil, ErrConfiguration
	}
	return []demandrepair.InstallationRepository{{ID: 9007199254740993, Owner: "example", Name: "renamed"}}, nil
}
func TestRepositoryCandidatesAuthorizedDiscoveryNoWrites(t *testing.T) {
	h, read, write := managementFixture(t)
	path := "/admin/api/v1/repository-candidates"
	f := &testInstallationReader{}
	if w := request(t, h, "GET", path, read); w.Code != 404 {
		t.Fatal(w.Code)
	}
	if e := h.SetRepositoryCatalog(f); e != nil {
		t.Fatal(e)
	}
	for _, v := range []struct {
		method, path, token string
		code                int
	}{{"POST", path, read, 405}, {"GET", path, write, 401}, {"GET", path + "?repo=x", read, 400}} {
		if w := request(t, h, v.method, v.path, v.token); w.Code != v.code || f.calls != 0 {
			t.Fatal(w.Code, f.calls)
		}
	}
	w := request(t, h, "GET", path, read)
	if w.Code != 200 || f.calls != 1 || !strings.Contains(w.Body.String(), `"github_id":"9007199254740993"`) || !strings.Contains(w.Body.String(), `"registration_available":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(t, h, "GET", "/admin/api/v1/overview", read)
	var data map[string]any
	if json.Unmarshal(w.Body.Bytes(), &data) != nil || data["repository_catalog_available"] != true || f.calls != 1 {
		t.Fatal("catalog must not auto-run from overview", w.Code, w.Body.String())
	}
	f.fail = true
	if w = request(t, h, "GET", path, read); w.Code != 503 || strings.Contains(w.Body.String(), "renamed") {
		t.Fatal(w.Code, w.Body.String())
	}
}

type testRepositoryReviewer struct {
	testInstallationReader
	reviewed int
}

func (f *testRepositoryReviewer) Review(_ context.Context, id int64) (demandrepair.RepositoryReview, error) {
	f.reviewed++
	if f.fail || id != 9007199254740993 {
		return demandrepair.RepositoryReview{}, ErrConfiguration
	}
	return demandrepair.RepositoryReview{Repository: demandrepair.InstallationRepository{ID: id, Owner: "demo", Name: "renamed", OwnerID: 42}, Archived: true}, nil
}
func TestRepositoryReviewOnlyCanonicalAuthorizedGET(t *testing.T) {
	h, read, write := managementFixture(t)
	v := &testRepositoryReviewer{}
	if e := h.SetRepositoryCatalog(v); e != nil {
		t.Fatal(e)
	}
	base := repositoryReviewPrefix
	id := "9007199254740993"
	for _, tc := range []struct {
		method, path, token string
		code                int
	}{
		{"GET", base + id, write, 401}, {"POST", base + id, read, 405}, {"GET", base + id + "?name=repo", read, 400}, {"GET", base + "01", read, 400}, {"GET", base + "%31", read, 400}, {"GET", base + "name/other", read, 400}, {"GET", base + "0", read, 400}, {"GET", base + "9223372036854775808", read, 400},
	} {
		w := request(t, h, tc.method, tc.path, tc.token)
		if w.Code != tc.code || v.reviewed != 0 {
			t.Fatalf("%s: %d; reads=%d", tc.path, w.Code, v.reviewed)
		}
	}
	w := request(t, h, "GET", base+id, read)
	if w.Code != 200 || v.reviewed != 1 || !strings.Contains(w.Body.String(), `"github_id":"9007199254740993"`) || !strings.Contains(w.Body.String(), `"registration_available":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	v.fail = true
	if w = request(t, h, "GET", base+id, read); w.Code != 503 || strings.Contains(w.Body.String(), "renamed") {
		t.Fatal(w.Code, w.Body.String())
	}
}
