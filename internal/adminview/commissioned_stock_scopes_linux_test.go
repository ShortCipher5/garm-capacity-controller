//go:build linux

package adminview

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func enrolledStockTarget(t *testing.T, s *admission.SQLiteStore) admission.Tier2StockStageTargetPin {
	return enrollStockHost(t, s, "fixture-host", "116a24d9-2c28-4efd-a1a1-d05065ec7dc6")
}

func enrollStockHost(t *testing.T, s *admission.SQLiteStore, host, requestID string) admission.Tier2StockStageTargetPin {
	t.Helper()
	ctx := t.Context()
	if err := s.InitializeGuidedOnboarding(ctx); err != nil {
		t.Fatal(err)
	}
	daemon := testsupport.NewFakeIncus(t, host)
	daemon.SetHostResources(8, 16<<30, nil)
	daemon.SetConnectedEnrollmentPool("dir", 12000<<20, 2000<<20)
	client := daemon.ConnectedEnrollmentObserver(t, "runner-pool")
	identity, err := client.PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := s.PutConnection(ctx, admission.Connection{ID: host + "-incus", CredentialRef: host + "-read", Endpoint: daemon.Server.URL, Project: "runners", ServerKeySHA256: identity.ServerKeyFingerprint()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn, err = s.TransitionConnection(ctx, conn.ID, conn.Revision, "approved", conn.ServerKeySHA256)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC()
	bracket, _, err := client.BeginDiscoveryOrigin(ctx, requestID, conn.ID, conn.Revision)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := client.ReadConnectedReviewCapability(ctx, bracket)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := bracket.Finish()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, _ := json.Marshal(map[string]any{"connected_enrollment_capability": capability})
	review, err := s.RecordConnectionDiscoveryReviewWithOrigin(ctx, requestID, conn.ID, start, snapshot, nil, conn.Revision, origin)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := client.ObserveConnectedEnrollment(ctx, review.ID, review.Revision, review.Profile, conn.Revision)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.EnrollConnectedHostFromReview(ctx, host, admission.Resources{CPU: 1000, RAM: 2048, Disk: 4096, Runners: 1}, "disabled", review, proof)
	if err != nil {
		t.Fatal(err)
	}
	return admission.Tier2StockStageTargetPin{HostID: host, CredentialRef: conn.CredentialRef, Endpoint: conn.Endpoint, Project: conn.Project, StoragePool: "runner-pool", DaemonSPKISHA256: conn.ServerKeySHA256}
}

func TestCommissionedNativeRepositoriesDoNotShareReviewsOrReceipts(t *testing.T) {
	stockCommissioningJourney(t, false)
}
func TestTwoNewHostsAndReturnedStockPoolsReachOriginalWriterActivation(t *testing.T) {
	stockCommissioningJourney(t, true)
}
func stockCommissioningJourney(t *testing.T, fresh bool) {
	type repo struct {
		id, pool, name string
		github         int64
	}
	scopes := []repo{
		{"61cc3744-4060-4959-9e2d-62e93485471c", "3c5d53b7-1d90-4025-9289-f4719eabe32b", "alpha", 101},
		{"2d36b32e-9775-4a8d-b583-8aae70817cd8", "67f3f68b-5cbf-467a-b940-b76cabb2e225", "beta", 102},
	}
	github := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.Header.Get("Authorization") == "Bearer fixture-github-read" {
			switch r.URL.Path {
			case "/repos/team/alpha/actions/jobs/701":
				fmt.Fprint(w, `{"id":701,"status":"queued","labels":["linux"],"run_id":7001}`)
				return
			case "/repos/team/alpha/actions/runs/7001":
				fmt.Fprint(w, `{"id":7001,"workflow_id":123,"repository":{"id":101}}`)
				return
			}
		}
		for _, s := range scopes {
			if r.Method == "GET" && r.URL.Path == "/repos/team/"+s.name && r.Header.Get("Authorization") == "Bearer fixture-github-read" {
				fmt.Fprintf(w, `{"id":%d,"name":%q,"full_name":%q,"owner":{"login":"team","id":99}}`, s.github, s.name, "team/"+s.name)
				return
			}
		}
		t.Errorf("out-of-scope GitHub request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(403)
	}))
	t.Cleanup(github.Close)
	const controller = "11111111-1111-4111-8111-111111111111"
	const forge = "reviewed-github"
	posts := map[string]*atomic.Int64{}
	nativeEnabled := map[string]*atomic.Bool{}
	for _, s := range scopes {
		posts[s.id] = new(atomic.Int64)
		nativeEnabled[s.pool] = new(atomic.Bool)
	}
	var wrongReadback atomic.Bool
	poolReadback := func(s repo) map[string]any {
		generation := 1
		if nativeEnabled[s.pool].Load() {
			generation++
		}
		return map[string]any{"id": s.pool, "repo_id": s.id, "provider_name": "capacity", "max_runners": 2, "min_idle_runners": 0, "enabled": nativeEnabled[s.pool].Load(), "generation": generation, "image": "linux", "flavor": "small", "os_type": "linux", "os_arch": "amd64", "enable_shell": false, "extra_specs": map[string]any{}, "tags": []any{map[string]string{"name": "linux"}}, "endpoint": map[string]string{"name": forge}, "template_id": 12}
	}
	stock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "Bearer fixture-native-site-operator" && r.Method == "PUT" {
			var change struct {
				Enabled bool `json:"enabled"`
			}
			if json.NewDecoder(r.Body).Decode(&change) != nil || !change.Enabled {
				http.Error(w, "invalid", 400)
				return
			}
			if p := scopes[0]; r.URL.Path == "/api/v1/pools/"+p.pool && posts[p.id].Load() == 1 {
				nativeEnabled[p.pool].Store(true)
				_ = json.NewEncoder(w).Encode(poolReadback(p))
				return
			}
			http.NotFound(w, r)
			return
		}
		if auth != "Bearer fixture-stage" && (auth != "Bearer fixture-read" || r.Method != "GET") {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		if r.Method == "GET" && r.URL.Path == "/api/v1/controller" {
			enc.Encode(map[string]string{"controller_id": controller, "version": "v0.2.2"})
			return
		}
		for _, s := range scopes {
			base := "/api/v1/repositories/" + s.id
			list := r.URL.Path == "/api/v1/repositories" && r.URL.Query().Get("name") == s.name && r.URL.Query().Get("owner") == "team" && r.URL.Query().Get("endpoint") == forge
			if r.Method == "GET" && (r.URL.Path == base || list) {
				end := map[string]string{"name": forge, "endpoint_type": "github", "base_url": "https://github.com", "api_base_url": "https://api.github.com"}
				row := map[string]any{"id": s.id, "name": s.name, "owner": "team", "pool_balancing_type": "roundrobin", "endpoint": end, "credentials_id": 27, "credentials_name": "reviewed-app", "credentials": map[string]any{"name": "reviewed-app", "id": 27, "forge_type": "github", "auth-type": "app", "endpoint": end, "updated_at": "2026-01-01T00:00:00Z"}}
				if wrongReadback.Load() && s.id == scopes[1].id && !list {
					row["id"] = scopes[0].id
				}
				if list {
					enc.Encode([]any{row})
				} else {
					enc.Encode(row)
				}
				return
			}
			if r.Method == "POST" && r.URL.Path == base+"/pools" && auth == "Bearer fixture-stage" {
				var body struct {
					Enabled  bool
					MinIdle  int `json:"min_idle_runners"`
					Template int `json:"template_id"`
				}
				if json.NewDecoder(r.Body).Decode(&body) != nil || body.Enabled || body.MinIdle != 0 || body.Template != 12 {
					t.Error("pool stage changed its scope")
					w.WriteHeader(400)
					return
				}
				posts[s.id].Add(1)
			} else if r.Method != "GET" || r.URL.Path != base+"/pools/"+s.pool || posts[s.id].Load() != 1 {
				continue
			}
			enc.Encode(poolReadback(s))
			return
		}
		t.Errorf("out-of-scope GARM request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(403)
	}))
	t.Cleanup(stock.Close)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	gc := demandobserver.Config{Enabled: true, GitHubEndpoint: github.URL, GitHubAuthority: "github.com", GitHubCAFile: filepath.Join(dir, "ca"), GitHubTokenFile: filepath.Join(dir, "token"), CheckpointPath: filepath.Join(dir, "unused"), InitialFrom: time.Now().Add(-time.Hour), IntervalSeconds: 60, MaxBackoffSeconds: 90}
	if err := os.WriteFile(gc.GitHubCAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: github.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gc.GitHubTokenFile, []byte("fixture-github-read"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, s := range scopes {
		gc.Repositories = append(gc.Repositories, demandrepair.Repository{GarmID: s.id, Host: "github.com", Owner: "team", Name: s.name})
	}
	journalPath := filepath.Join(dir, "management.db")
	journal, err := garmmanagement.InitializeJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(stock.Certificate())
	trust := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	var h *Handler
	var read, write, ledger, identity string
	pins := map[string]admission.Tier2StockStageTargetPin{}
	if fresh {
		ledger, identity = filepath.Join(dir, "runtime.db"), filepath.Join(dir, "lineage")
		if err := admission.InitializeSQLite(ledger, identity, admission.Config{Global: admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}, Hosts: map[string]admission.Host{}, Pools: map[string]admission.Pool{}, MaxObservationAge: time.Minute}); err != nil {
			t.Fatal(err)
		}
		store, err := admission.OpenRuntimeSQLite(ledger, identity)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		read, write = strings.Repeat("a", 64), strings.Repeat("b", 64)
		h, err = New(store, read, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		if err = h.EnableManagement(write); err != nil {
			t.Fatal(err)
		}
		for i, s := range scopes {
			pins[s.id] = enrollStockHost(t, store, "fixture-"+s.name, fmt.Sprintf("116a24d9-2c28-4efd-a1a1-d05065ec7dc%d", i))
		}
	} else {
		h, read, write = managementFixture(t)
		pin := enrolledStockTarget(t, h.store)
		for _, s := range scopes {
			pins[s.id] = pin
		}
	}
	h.guidedOnboarding = true
	target := func(id string) string {
		if fresh {
			if p, ok := pins[id]; ok {
				return p.HostID
			}
			return "fixture-alpha"
		}
		return "shared"
	}
	mount := func(h *Handler, j *garmmanagement.Journal) {
		t.Helper()
		for _, s := range scopes {
			locator := demandobserver.RepositoryIdentityPin{GarmID: s.id, GitHubID: s.github, Slug: "team/" + s.name}
			gr, err := demandobserver.NewRepositoryIdentityReader(gc, locator)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(gr.Close)
			c := garmapi.ManagementConfig{Endpoint: stock.URL, Token: "fixture-read", Trust: trust, Providers: []string{"capacity"}, RepositoryIDs: []string{s.id}}
			ro, err := garmapi.NewManagement(c)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(ro.Close)
			reader, err := garmmanagement.New(ro, j)
			if err != nil {
				t.Fatal(err)
			}
			spec := garmapi.DisabledPoolSpec{ProviderName: "capacity", MaxRunners: 2, Image: "linux", Flavor: "small", Arch: "amd64", Tags: []string{"linux"}, TemplateID: 12}
			c.Token = "fixture-stage"
			rw, err := garmapi.NewStockPoolStageClient(c, spec)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(rw.Close)
			writer, err := garmmanagement.New(rw, j)
			if err != nil {
				t.Fatal(err)
			}
			handoff, err := garmmanagement.NewStockRepositoryHandoff(reader, gr, locator, forge, garmmanagement.StockRepositoryHandoffPin{Controller: controller, GitHubOwnerID: 99, GitHubSource: fmt.Sprintf("%x", sha256.Sum256([]byte(github.URL+"\x00github.com"))), CredentialName: "reviewed-app", CredentialID: 27, CredentialUpdatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
			if err != nil {
				t.Fatal(err)
			}
			stage, err := garmmanagement.NewReviewedTier2StockStager(reader, writer, gr, garmmanagement.Tier2StockStageScope{OriginRequestID: handoff.LinkID(), RepositoryID: s.id, ForgeEndpoint: forge, Spec: spec, ManualHandoff: handoff})
			if err != nil {
				t.Fatal(err)
			}
			pin := pins[s.id]
			if err := h.ConfigureCommissionedStockScope(target(s.id), pin, handoff, stage, func(ctx context.Context) (admission.Tier2LinkEnrollmentRef, error) {
				return h.store.Tier2StockStageEnrollment(ctx, pin)
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	mount(h, journal)
	send := func(route string, body map[string]any, want int) map[string]any {
		t.Helper()
		b, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", "https://127.0.0.1"+route, strings.NewReader(string(b)))
		req.Header.Set("Origin", "https://127.0.0.1")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+write)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d: %s", route, b, w.Code, want, w.Body)
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	body := func(id string) map[string]any { return map[string]any{"target": target(id), "repository_id": id} }
	confirm := func(id string, token any) map[string]any {
		return map[string]any{"target": target(id), "repository_id": id, "review_token": token, "confirm": true}
	}
	send(stockRepositoryHandoffPath+"review", map[string]any{"target": target(scopes[0].id)}, 400)
	send(stockRepositoryHandoffPath+"review", body("020b7751-f826-4e6b-9e18-4a85bdf32d27"), 404)
	for _, id := range []string{scopes[0].id, scopes[1].id, "020b7751-f826-4e6b-9e18-4a85bdf32d27"} {
		policy, err := h.store.BrokerPolicy(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		policy.Repositories = append(policy.Repositories, admission.BrokerRepositoryPolicy{ID: id, Weight: 1, Pools: []admission.BrokerPoolPolicy{}})
		raw, _ := json.Marshal(policy)
		rec := post(t, h, "PUT", "/admin/api/v1/broker-policy", write, string(raw))
		if rec.Code != 400 {
			t.Fatalf("generic API introduced repo %s: %d %s", id, rec.Code, rec.Body)
		}
	}
	receipts := map[string]any{}
	revisions := map[string]any{}
	for i, s := range scopes {
		pin := pins[s.id]
		other := scopes[1-i]
		review := send(stockRepositoryHandoffPath+"review", body(s.id), 200)
		send(stockRepositoryHandoffPath+"confirm", confirm(other.id, review["review_token"]), 409)
		added := send(stockRepositoryHandoffPath+"confirm", confirm(s.id, review["review_token"]), 200)
		if added["repository_id"] != s.id || added["name"] != s.name {
			t.Fatal(added)
		}
		stage := send(tier2StockStageReviewPath, body(s.id), 200)
		send(tier2StockStageConfirmPath, confirm(other.id, stage["review_token"]), 409)
		got := send(tier2StockStageConfirmPath, confirm(s.id, stage["review_token"]), 200)
		if got["repository"] != s.id || got["pool"] != s.pool {
			t.Fatal(got)
		}
		receipts[s.id] = got["stage_id"]
		if i == 0 {
			send(tier2StockStageStatusPath, body(other.id), 409)
		}
		form := map[string]any{"repository_id": s.id, "pool_id": other.pool, "stage_only": true, "host_id": pin.HostID, "reason": "fixture reviewed scope"}
		send("/admin/api/v1/garm/repository-link-policy", form, 422)
		form["pool_id"] = s.pool
		link := send("/admin/api/v1/garm/repository-link-policy", form, 200)
		revisions[s.id] = link["revision"]
		response := request(t, h, "GET", "/admin/api/v1/garm/repository-lifecycle/"+s.id, read)
		var view RepositoryLifecycleView
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &view) != nil || view.StockHandoff == nil || view.StockHandoff.PoolID != s.pool || view.StockHandoff.RepositoryID != s.id {
			t.Fatalf("lifecycle: %d %s", response.Code, response.Body)
		}
	}
	wrongReadback.Store(true)
	send(stockRepositoryHandoffPath+"status", body(scopes[1].id), 409)
	send(stockRepositoryHandoffPath+"status", body(scopes[0].id), 200)
	if got := send(tier2StockStageStatusPath, body(scopes[1].id), 200); got["stage_id"] != receipts[scopes[1].id] {
		t.Fatal("current drift changed historical receipt", got)
	}
	wrongReadback.Store(false)
	if receipts[scopes[0].id] == receipts[scopes[1].id] {
		t.Fatal("shared stage identity")
	}
	if fresh {
		browser := startCommissioningBrowser(t, h)
		prepare := func(s repo) admission.StockRouteActivationPin {
			req := request(t, h, "GET", "/admin/api/v1/garm/repository-lifecycle/"+s.id, read)
			var v RepositoryLifecycleView
			if req.Code != 200 || json.Unmarshal(req.Body.Bytes(), &v) != nil || v.StockHandoff.NewRoute == nil || v.StockHandoff.NewRoute.StageID != receipts[s.id] {
				t.Fatalf("missing original stock route review %d %s", req.Code, req.Body)
			}
			form := map[string]any{"repository_id": s.id, "pool_id": s.pool, "host_id": pins[s.id].HostID, "revision": v.PolicyRevision, "dormant_revision": v.StockHandoff.DormantRevision, "reason": "fixture activate with zero initial limits", "new_route_review_sha256": strings.Repeat("0", 64)}
			send("/admin/api/v1/garm/repository-link-policy", form, 422)
			form["new_route_review_sha256"] = v.StockHandoff.NewRoute.ReviewSHA256
			if browser != nil {
				browser.step(t, "route", pins[s.id].HostID, s.id, s.pool)
				p, err := h.store.PreparedStockRoute(t.Context(), s.id)
				if err != nil || p.PoolID != s.pool || p.Sequence <= 0 {
					t.Fatalf("browser stock receipt %+v %v", p, err)
				}
				return p
			}
			out := send("/admin/api/v1/garm/repository-link-policy", form, 200)
			record := admission.StockRouteActivationPin{PoolID: s.pool, Sequence: int64(out["sequence"].(float64))}
			if record.Sequence <= 0 || out["pool_id"] != s.pool {
				t.Fatal(out)
			}
			return record
		}
		var prepared []admission.StockRouteActivationPin
		var jobs []stockScopeFixture
		for _, s := range scopes {
			prepared = append(prepared, prepare(s))
			jobs = append(jobs, stockScopeFixture{s.id, s.pool, s.github, pins[s.id], func() map[string]any {
				if posts[s.id].Load() != 1 {
					t.Fatal("missing original pool")
				}
				return poolReadback(s)
			}})
		}
		policy, err := h.store.BrokerPolicy(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(policy.Repositories) != 2 {
			t.Fatalf("incorrect policy: %+v", policy)
		}
		for _, r := range policy.Repositories {
			if r.MaxRunners != 0 || len(r.Pools) != 1 || r.Pools[0].MaxRunners != 0 {
				t.Fatalf("prepared route escaped its hold: %+v", r)
			}
		}
		policy.Repositories[0].MaxRunners = 1
		policy.Repositories[0].Pools[0].MaxRunners = 1
		if err := h.store.ReplaceBrokerPolicy(t.Context(), policy); err == nil {
			t.Fatal("v32 general policy editor enabled a held stock route")
		}
		roots := x509.NewCertPool()
		roots.AddCert(github.Certificate())
		githubJobs, err := demandrepair.NewGitHub(github.URL, "github.com", "fixture-read", func(context.Context, string) (string, error) { return "fixture-github-read", nil }, &tls.Config{RootCAs: roots}, gc.Repositories)
		if err != nil {
			t.Fatal(err)
		}
		defer githubJobs.Close()
		activateNewStockFixture(t, h, read, write, ledger, identity, controller, jobs, prepared, browser, githubJobs, func() {
			req, err := http.NewRequest("PUT", stock.URL+"/api/v1/pools/"+scopes[0].pool, strings.NewReader(`{"enabled":true}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer fixture-native-site-operator")
			resp, err := stock.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 || !nativeEnabled[scopes[0].pool].Load() || nativeEnabled[scopes[1].pool].Load() {
				t.Fatal("native pool enable scope")
			}
		})
		return
	}
	first, second := scopes[0], scopes[1]
	unlink := map[string]any{"repository_id": first.id, "dormant_revision": revisions[second.id], "reason": "withdraw exact dormant link"}
	send("/admin/api/v1/garm/repository-unlink", unlink, 409)
	unlink["dormant_revision"] = revisions[first.id]
	send("/admin/api/v1/garm/repository-unlink", unlink, 200)
	remaining, err := h.store.StockRepositoryDormantLink(t.Context(), second.id)
	if err != nil || remaining.State != "linked" {
		t.Fatal(remaining, err)
	}
	reopened, err := garmmanagement.OpenJournal(journalPath, journal.Lineage())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	newHandler, err := New(h.store, read, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	h = newHandler
	if err = h.EnableManagement(write); err != nil {
		t.Fatal(err)
	}
	h.guidedOnboarding = true
	mount(h, reopened)
	for _, s := range scopes {
		got := send(tier2StockStageStatusPath, body(s.id), 200)
		if got["stage_id"] != receipts[s.id] || got["repository"] != s.id || got["pool"] != s.pool || posts[s.id].Load() != 1 {
			t.Fatal(got)
		}
		native := send(stockRepositoryHandoffPath+"status", body(s.id), 200)
		if native["repository_id"] != s.id || native["credential_name"] != "reviewed-app" {
			t.Fatal(native)
		}
	}
}
