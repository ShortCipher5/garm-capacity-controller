package garmmanagement

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

type stockReviewFixture struct{ renamed atomic.Bool }

func (f *stockReviewFixture) Review(_ context.Context, id int64) (demandrepair.RepositoryReview, error) {
	name := ".github"
	if f.renamed.Load() {
		name = "renamed"
	}
	return demandrepair.RepositoryReview{Repository: demandrepair.InstallationRepository{ID: id, OwnerID: 44, Owner: "example", Name: name}}, nil
}

func TestStockRepositoryEnrollmentAndPoolOnDisposableTLS(t *testing.T) {
	const garmToken = "fixture-only-garm-management-token"
	const hook = "fixture-only-webhook-do-not-log"
	const controller = "55555555-2222-4333-8444-555555555555"
	const group = "11111111-2222-4333-8444-555555555555"
	for _, mode := range []string{"ok", "known duplicate", "lost ACK", "malformed ACK", "readback failed", "credential mismatch", "rename", "predispatch"} {
		t.Run(mode, func(t *testing.T) {
			var mu sync.Mutex
			repoPosts, poolPosts := 0, 0
			canRead := mode != "readback failed"
			endpoint := map[string]any{"name": "github.com", "endpoint_type": "github", "base_url": "https://github.com", "api_base_url": "https://api.github.com"}
			credentials := map[string]any{"id": 3, "name": "fixture-app", "auth-type": "app", "forge_type": "github", "endpoint": endpoint}
			repository := map[string]any{"id": repoID, "owner": "example", "name": ".github", "credentials_name": "fixture-app", "credentials_id": 3, "credentials": credentials, "endpoint": endpoint, "agent_mode": false, "pool_balancing_type": "roundrobin"}
			pool := map[string]any{"id": poolID, "repo_id": repoID, "provider_name": "capacity", "max_runners": 2, "min_idle_runners": 0, "enabled": false, "generation": 1, "image": "linux", "flavor": "small", "os_type": "linux", "os_arch": "amd64", "enable_shell": false, "extra_specs": map[string]any{}, "tags": []any{map[string]any{"name": "linux"}}, "template_id": 43, "endpoint": endpoint}
			f := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.Header.Get("Authorization") != "Bearer "+garmToken {
					t.Error("unexpected GARM authentication")
					w.WriteHeader(401)
					return
				}
				var output any
				switch r.Method + " " + r.URL.Path {
				case "GET /api/v1/controller":
					output = map[string]any{"controller_id": controller, "version": "v0.2.2"}
				case "GET /api/v1/github/credentials/3":
					output = credentials
					if mode == "credential mismatch" {
						output = map[string]any{"id": 3, "name": "different-app", "auth-type": "app", "forge_type": "github", "endpoint": endpoint}
					}
				case "GET /api/v1/repositories":
					q := r.URL.Query()
					if q.Get("owner") != "example" || q.Get("name") != ".github" || q.Get("endpoint") != "github.com" {
						t.Error("unscoped duplicate preflight")
					}
					if mode == "known duplicate" {
						output = []any{repository}
					} else {
						output = []any{}
					}
				case "POST /api/v1/repositories":
					repoPosts++
					var body map[string]any
					if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 7 || body["owner"] != "example" || body["name"] != ".github" ||
						body["credentials_name"] != "fixture-app" || body["webhook_secret"] != hook || body["pool_balancer_type"] != "roundrobin" ||
						body["forge_type"] != "github" || body["agent_mode"] != false {
						t.Error("wrong stock repository write")
					}
					output = repository
					if mode == "lost ACK" {
						w.WriteHeader(503)
						return
					}
					if mode == "malformed ACK" {
						output = map[string]any{"id": repoID}
					}
				case "GET /api/v1/repositories/" + repoID:
					if !canRead {
						w.WriteHeader(503)
						return
					}
					output = repository
				case "POST /api/v1/repositories/" + repoID + "/pools":
					poolPosts++
					var body map[string]any
					if json.NewDecoder(r.Body).Decode(&body) != nil || body["enabled"] != false || body["min_idle_runners"] != float64(0) || body["template_id"] != float64(43) || body["enable_shell"] != false {
						t.Error("stock pool was not created with safe disabled zero-idle settings")
					}
					output = pool
				case "GET /api/v1/repositories/" + repoID + "/pools/" + poolID:
					output = pool
				default:
					t.Errorf("unexpected route %s %s", r.Method, r.URL.Path)
					w.WriteHeader(404)
					return
				}
				_ = json.NewEncoder(w).Encode(output)
			}))
			defer f.Close()
			trust := x509.NewCertPool()
			trust.AddCert(f.Certificate())
			client, e := garmapi.NewManagement(garmapi.ManagementConfig{Endpoint: f.URL, Token: garmToken, Trust: &tls.Config{RootCAs: trust}, Providers: []string{"capacity"}, AllowWrites: true, AllowStockRepositoryEnrollment: true, AllowStockDisabledPoolCreation: true})
			if e != nil {
				t.Fatal(e)
			}
			defer client.Close()
			fr := &stockReviewFixture{}
			missingSecret := mode == "predispatch"
			wr, e := NewStockRepositoryWriter(client, fr, garmapi.StockRepositoryRecipe{ControllerID: controller, CredentialID: 3, CredentialName: "fixture-app", EndpointName: "github.com"}, fingerprint, fingerprint, func(context.Context) (string, error) {
				if missingSecret {
					return "", errors.New("unavailable")
				}
				return hook, nil
			})
			if e != nil {
				t.Fatal(e)
			}
			spec := nativeStageSpec()
			spec.TemplateID = 43
			if e = wr.SetPoolRecipe(StockRepositoryPoolRecipe{Spec: spec, GroupID: group}); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(privateJournalDir(t), "new-stock-repo.db")
			j, e := InitializeJournal(path)
			if e != nil {
				t.Fatal(e)
			}
			defer j.Close()
			m, e := New(wr, j)
			if e != nil {
				t.Fatal(e)
			}
			ctx := context.Background()
			review, e := m.ReviewStockRepository(ctx, 42)
			if e != nil || review.GitHubRepositoryID != "42" || review.GroupID != group || !review.PoolStagingAvailable {
				t.Fatal(review, e)
			}
			if mode == "rename" {
				fr.renamed.Store(true)
			}
			fresh, e := m.ConfirmStockRepository(ctx, 42, review.Revision, false)
			switch mode {
			case "ok":
				if e != nil || fresh.RepositoryID != repoID || !fresh.Confirmed || !fresh.StockBindingObserved {
					t.Fatal(fresh, e)
				}
				replay, e := m.ConfirmStockRepository(ctx, 42, review.Revision, false)
				if e != nil || replay != fresh {
					t.Fatal(replay, e)
				}
				if _, e = client.Repository(ctx, repoID); !errors.Is(e, garmapi.ErrManagementUnsafe) {
					t.Fatal("normal write scope widened", e)
				}
				staged, e := m.StageStockRepositoryPool(ctx, 42, review.Revision, false)
				if e != nil || staged != (StockRepositoryPoolProof{repoID, poolID, group, stagedRepositoryPoolKey(fresh)}) {
					t.Fatal(staged, e)
				}
				if e = m.RecordStockRepositoryBudget(ctx, staged, 3); e != nil {
					t.Fatal(e)
				}
				if e = m.RecordStockRepositoryBudget(ctx, staged, 3); e != nil {
					t.Fatal("stage replay", e)
				}
				j2, e := OpenJournal(path, j.Lineage())
				if e != nil {
					t.Fatal(e)
				}
				defer j2.Close()
				againM, e := New(wr, j2)
				if e != nil {
					t.Fatal(e)
				}
				if e = againM.RecordStockRepositoryBudget(ctx, staged, 3); e != nil {
					t.Fatal("stage not durable", e)
				}
				altered := staged
				altered.PoolID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
				if e = m.RecordStockRepositoryBudget(ctx, altered, 3); e == nil {
					t.Fatal("unproven pool accepted")
				}
				observed, e := m.StageStockRepositoryPool(ctx, 42, review.Revision, true)
				if e != nil || observed != staged {
					t.Fatal(observed, e)
				}
				again, e := m.StageStockRepositoryPool(ctx, 42, review.Revision, false)
				if e != nil || again != staged {
					t.Fatal(again, e)
				}
			case "known duplicate", "credential mismatch", "rename":
				if e == nil {
					t.Fatal("unqualified repository accepted")
				}
				if pending, x := m.Status(ctx); x != nil || pending.WriteBlocked {
					t.Fatal(pending, x)
				}
			case "lost ACK", "malformed ACK":
				if !errors.Is(e, ErrOutcomeUnknown) {
					t.Fatal(e)
				}
				if _, e = m.ConfirmStockRepository(ctx, 42, review.Revision, false); !errors.Is(e, ErrBlocked) {
					t.Fatal(e)
				}
				if _, e = m.ConfirmStockRepository(ctx, 42, review.Revision, true); !errors.Is(e, ErrBlocked) {
					t.Fatal("unacknowledged action guessed", e)
				}
			case "predispatch":
				if !errors.Is(e, garmapi.ErrManagementNotDispatched) {
					t.Fatal(e)
				}
				status, x := m.Status(ctx)
				if x != nil || status.WriteBlocked {
					t.Fatal(status, x)
				}
				const unrelated = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
				if _, e = j.begin(ctx, Intent{RequestID: unrelated, Kind: "pool", Target: unrelated, Reason: "unrelated", Before: encoded(struct{}{}), Desired: encoded(struct{}{})}, fingerprint, fingerprint); e != nil {
					t.Fatal("unrelated write slot blocked", e)
				}
				if e = j.finish(ctx, unrelated, "rejected", nil); e != nil {
					t.Fatal(e)
				}
				if repoPosts != 0 {
					t.Fatal("possible POST on rejected dispatch")
				}
				missingSecret = false
				retry, e := m.ConfirmStockRepository(ctx, 42, review.Revision, false)
				if e != nil || !retry.StockBindingObserved {
					t.Fatal(retry, e)
				}
			case "readback failed":
				if !errors.Is(e, ErrOutcomeUnknown) {
					t.Fatal(e)
				}
				mu.Lock()
				canRead = true
				mu.Unlock()
				fresh, e = m.ConfirmStockRepository(ctx, 42, review.Revision, true)
				if e != nil || fresh.RepositoryID != repoID || !fresh.Confirmed || !fresh.StockBindingObserved {
					t.Fatal(fresh, e)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			wantRepo, wantPool := 1, 0
			if mode == "known duplicate" || mode == "credential mismatch" || mode == "rename" {
				wantRepo = 0
			}
			if mode == "ok" {
				wantPool = 1
			}
			if repoPosts != wantRepo || poolPosts != wantPool {
				t.Fatal(repoPosts, poolPosts)
			}
		})
	}
}
