package adminview

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

func TestFleetArchiveReadAuthorization(t *testing.T) {
	h, _, token := fixture(t)
	if r := request(t, h, "GET", observationPath, token); r.Code != 404 {
		t.Fatal(r.Code)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := observations.Init(dir, "site", 7, 100); err != nil {
		t.Fatal(err)
	}
	a, err := observations.Open(dir, "site", true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	at := time.Now().UTC().Add(-time.Minute)
	if _, err := a.Import(t.Context(), []observations.Event{{Source: "fixture", EventID: "a", Kind: "queued", Repository: "repo", JobID: "job", OccurredAt: at, ObservedAt: at, Synthetic: true, Confidence: "provider"}}); err != nil {
		t.Fatal(err)
	}
	h.SetObservations(a)
	if r := request(t, h, "GET", observationPath, ""); r.Code != 401 {
		t.Fatal(r.Code)
	}
	if r := request(t, h, "POST", observationPath, token); r.Code != 405 {
		t.Fatal(r.Code)
	}
	for _, q := range []string{"?token=invalid", "?limit=0", "?limit=257", "?before=0", "?group=a&group=b", "?kind=incorrect", "?from=invalid"} {
		if r := request(t, h, "GET", observationPath+q, token); r.Code != 400 {
			t.Fatal(q, r.Code)
		}
	}
	r := request(t, h, "GET", observationPath+"?synthetic=true&repository=repo&job_id=job", token)
	var p observations.Page
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &p) != nil || len(p.Events) != 1 {
		t.Fatal(r.Code, r.Body.String())
	}
	r = request(t, h, "GET", "/admin/api/v1/overview", token)
	var v Overview
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &v) != nil || !v.ObservationsAvailable {
		t.Fatal(r.Code, r.Body.String())
	}
}
