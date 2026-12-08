package adminview

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

type fakeRepoRemovalBackend struct {
	err     error
	receipt garmapi.RepositoryRemovalReceipt
	called  int
}

func (f *fakeRepoRemovalBackend) RemoveRepositoryOrigin(_ context.Context, req garmapi.RepositoryRemovalRequest) (garmapi.RepositoryRemovalReceipt, error) {
	f.called++
	if f.err != nil {
		return garmapi.RepositoryRemovalReceipt{}, f.err
	}
	if f.receipt.RepositoryID == "" {
		return garmapi.RepositoryRemovalReceipt{
			Protocol: garmapi.RepositoryOriginProtocol, RequestID: req.RequestID,
			RepositoryID: req.RepositoryID, Removed: true, GitHubRepositoryUntouched: true,
		}, nil
	}
	return f.receipt, nil
}

func TestAdminRepositoryLifecyclePauseUnlinkAndSeparateRemove(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	const repoID = "11111111-2222-4333-8444-555555555555"
	const poolID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	const reqID = "22222222-3333-4444-8555-666666666666"

	store, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), admission.Config{
		Global: admission.Resources{CPU: 8000, RAM: 16384, Runners: 4},
		Hosts: map[string]admission.Host{
			"srv-1": {Budget: admission.Resources{CPU: 8000, RAM: 16384, Runners: 4}, Mode: "disabled", Healthy: true, ObservedAt: now},
		},
		Pools:             map[string]admission.Pool{poolID: {Budget: admission.Resources{CPU: 8000, RAM: 16384, Runners: 4}, Hosts: []string{"srv-1"}}},
		MaxObservationAge: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer store.Close()
	if err := store.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Revision: 0,
		Repositories: []admission.BrokerRepositoryPolicy{{
			ID: repoID, Weight: 1, MaxRunners: 3,
			Pools: []admission.BrokerPoolPolicy{{ID: poolID, MaxRunners: 3, WarmIdle: 1}},
		}},
		Groups: []admission.ServerGroup{},
	}); err != nil {
		t.Fatalf("ReplaceBrokerPolicy: %v", err)
	}

	readTok := strings.Repeat("a", 64)
	writeTok := strings.Repeat("b", 64)
	h, err := New(store, readTok, nil, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := h.EnableManagement(writeTok); err != nil {
		t.Fatalf("EnableManagement: %v", err)
	}

	post := func(path, payload string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://127.0.0.1"+path, strings.NewReader(payload))
		r.Header.Set("Authorization", "Bearer "+writeTok)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 1. GET lifecycle reports stock GARM removal unsupported and GitHub deletion blocked.
	getReq := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/garm/repository-lifecycle/"+repoID, nil)
	getReq.Header.Set("Authorization", "Bearer "+readTok)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET lifecycle status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	var view RepositoryLifecycleView
	if err := json.Unmarshal(getRec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode view: %v", err)
	}
	if view.GarmRemovalSupported || !view.GitHubRepositoryDeleteBlocked || view.UnlinkReady {
		t.Fatalf("unexpected lifecycle view: %+v", view)
	}

	// 2. Stock GARM remove returns 501 Not Implemented with manual guidance.
	remStock := post("/admin/api/v1/garm/repository-remove", `{"request_id":"`+reqID+`","repository_id":"`+repoID+`","reason":"cleanup"}`)
	if remStock.Code != http.StatusNotImplemented || !strings.Contains(remStock.Body.String(), "stock GARM v0.2.2") {
		t.Fatalf("expected 501 stock GARM notice, got %d body=%s", remStock.Code, remStock.Body.String())
	}

	// 3. Unlink refused (422) before pause.
	if w := post("/admin/api/v1/garm/repository-unlink", `{"revision":1,"repository_id":"`+repoID+`","reason":"unlink"}`); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 before pause, got %d body=%s", w.Code, w.Body.String())
	}

	// 4. Pause claims (200) -> then unlink (200).
	if w := post("/admin/api/v1/garm/repository-pause", `{"revision":1,"repository_id":"`+repoID+`","reason":"drain"}`); w.Code != http.StatusOK {
		t.Fatalf("expected 200 pause, got %d body=%s", w.Code, w.Body.String())
	}
	if w := post("/admin/api/v1/garm/repository-unlink", `{"revision":2,"repository_id":"`+repoID+`","reason":"unlink"}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"github_repository_untouched":true`) {
		t.Fatalf("expected 200 unlink, got %d body=%s", w.Code, w.Body.String())
	}

	// 5. Compatible GARM removal backend succeeds ONLY after controller unlink.
	backend := &fakeRepoRemovalBackend{}
	if err := h.SetRepositoryRemovalBackend(backend); err != nil {
		t.Fatalf("SetRepositoryRemovalBackend: %v", err)
	}
	remOK := post("/admin/api/v1/garm/repository-remove", `{"request_id":"`+reqID+`","repository_id":"`+repoID+`","reason":"remove registration"}`)
	if remOK.Code != http.StatusOK || backend.called != 1 {
		t.Fatalf("expected 200 compatible remove, got %d calls=%d body=%s", remOK.Code, backend.called, remOK.Body.String())
	}
}
