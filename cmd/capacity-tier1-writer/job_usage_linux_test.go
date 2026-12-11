//go:build linux

package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func TestWriterJobUsageRequiresScopedSeparateHistoryAndLoopback(t *testing.T) {
	c := writerJobUsageConfig{
		Dashboard: writerJobUsageDashboardConfig{
			Listen: "127.0.0.1:9444", Token: "/private/token", Assets: "/private/assets",
			TLS: securefiles.TLSFiles{Certificate: "/private/cert", Key: "/private/key"},
		},
		GitHubConfig: "/private/github", Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: "repo-1", GitHubID: 1}},
		History: jobUsageDirectory{"/private/history", 1, 2}, HistoryDigest: strings.Repeat("a", 64),
		Usage: jobUsageDirectory{"/private/usage", 1, 3}, Workflows: []jobUsageWorkflow{{Repository: 1, Workflow: 2}},
	}
	if !c.valid() {
		t.Fatal("scoped writer history refused")
	}
	for _, mutate := range []func(*writerJobUsageConfig){
		func(c *writerJobUsageConfig) { c.Usage = c.History },
		func(c *writerJobUsageConfig) { c.Workflows = []jobUsageWorkflow{{Repository: 3, Workflow: 2}} },
		func(c *writerJobUsageConfig) { c.Dashboard.Listen = "0.0.0.0:9444" },
		func(c *writerJobUsageConfig) { c.HistoryDigest = "" },
	} {
		bad := c
		mutate(&bad)
		if bad.valid() {
			t.Fatal("unscoped history or dashboard configuration passed")
		}
	}
}

func TestWriterUsageViewRefusesWritesAndFencedAuthorizedReads(t *testing.T) {
	called := false
	active := false
	view := readOnlyUsageDashboard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }), "token",
		func(context.Context) bool { return active })
	check := func(method, path string, auth []string, want int, calledHandler bool) string {
		t.Helper()
		called = false
		req := httptest.NewRequest(method, "https://localhost"+path, nil)
		for _, value := range auth {
			req.Header.Add("Authorization", value)
		}
		w := httptest.NewRecorder()
		view.ServeHTTP(w, req)
		if w.Code != want || called != calledHandler {
			t.Fatalf("%s %s: response %d, reached dashboard %t", method, path, w.Code, called)
		}
		return w.Body.String()
	}
	auth := []string{"Bearer token"}
	const overview = "/admin/api/v1/overview"
	const history = "/admin/api/v1/ci-health"
	check(http.MethodPost, history, auth, http.StatusMethodNotAllowed, false)
	check(http.MethodGet, history, nil, http.StatusUnauthorized, false)
	check(http.MethodGet, history, []string{"Bearer token", "Bearer token"}, http.StatusUnauthorized, false)
	check(http.MethodGet, history, auth, http.StatusServiceUnavailable, false)
	check(http.MethodGet, overview, auth, http.StatusServiceUnavailable, false)
	active = true
	check(http.MethodGet, history, auth, http.StatusOK, true)
	check(http.MethodGet, "/admin/api/v1/hosts", auth, http.StatusNotFound, false)
	check(http.MethodGet, "/admin/api/v1/profiles", auth, http.StatusNotFound, false)
	check(http.MethodGet, "/assets/admin.js", nil, http.StatusOK, true)
	if body := check(http.MethodGet, overview, auth, http.StatusOK, false); body != "{\"mode\":\"ci-health-only\",\"ci_health_available\":true}\n" {
		t.Fatalf("usage-only overview included unexpected data: %s", body)
	}
}

func TestWriterUsageWithdrawsOnUnknownAndRetiresOnlyOnPositiveFence(t *testing.T) {
	life, cancel := context.WithCancel(t.Context())
	defer cancel()
	withdrawn := 0
	withdraw := func() { withdrawn++ }
	if checkWriterUsagePublication(admission.ErrTier1NotActivated, withdraw, cancel) || life.Err() != nil || withdrawn != 1 {
		t.Fatal("unverified authority must withdraw publication without stopping mandatory lifecycle")
	}
	if !checkWriterUsagePublication(nil, withdraw, cancel) || life.Err() != nil || withdrawn != 1 {
		t.Fatal("same authority should resume publication without restarting lifecycle")
	}
	if checkWriterUsagePublication(jobobserver.ErrBoundWriterWithdrawn, withdraw, cancel) || life.Err() != context.Canceled || withdrawn != 2 {
		t.Fatal("positive lost authority must withdraw and permanently retire")
	}
}

func TestWriterUsageDashboardKeepsExactTimingWithoutUsableCounters(t *testing.T) {
	for _, tc := range []struct {
		name     string
		runs     int
		coverage string
		history  bool
	}{
		{"history unavailable", 1, "observed_subset", false},
		{"bounded partial", 26, "bounded_partial", false},
		{"committed history survives poll cleanup", 1, "observed_subset", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			created := now.Add(-time.Minute)
			repo := map[string]any{"id": 41, "full_name": "example/runner"}
			run := func(id int) map[string]any {
				return map[string]any{"id": id, "workflow_id": 42, "run_attempt": 1, "repository": repo, "created_at": created, "status": "queued"}
			}
			gh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer fixture-read" || r.Method != http.MethodGet {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				const base = "/repos/example/runner"
				switch {
				case r.URL.Path == base:
					_ = json.NewEncoder(w).Encode(repo)
				case r.URL.Path == base+"/actions/runs":
					runs := []map[string]any{}
					if r.URL.Query().Get("status") == "queued" {
						for i := range tc.runs {
							runs = append(runs, run(100+i))
						}
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(runs), "workflow_runs": runs})
				case strings.HasPrefix(r.URL.Path, base+"/actions/runs/"):
					var id int
					if n, _ := fmt.Sscanf(strings.TrimPrefix(r.URL.Path, base+"/actions/runs/"), "%d/attempts/1", &id); n != 1 || id < 100 || id >= 100+tc.runs {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					if strings.HasSuffix(r.URL.Path, "/jobs") {
						_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "jobs": []map[string]any{{
							"id": 1000 + id, "run_id": id, "run_attempt": 1, "status": "queued",
						}}})
					} else {
						_ = json.NewEncoder(w).Encode(run(id))
					}
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(gh.Close)
			dir := t.TempDir()
			ca, key := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "token")
			for path, value := range map[string][]byte{
				ca:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gh.Certificate().Raw}),
				key: []byte("fixture-read"),
			} {
				if err := os.WriteFile(path, value, 0600); err != nil {
					t.Fatal(err)
				}
			}
			pin := demandobserver.CIHealthRepositoryPin{GarmID: "repo", GitHubID: 41}
			source, err := demandobserver.NewCIHealthSource(demandobserver.Config{
				Enabled: true, IntervalSeconds: 60, MaxBackoffSeconds: 60, InitialFrom: created, CheckpointPath: "unused",
				GitHubEndpoint: gh.URL, GitHubAuthority: "github.example", GitHubCAFile: ca, GitHubTokenFile: key,
				Repositories: []demandrepair.Repository{{GarmID: "repo", Host: "github.example", Owner: "example", Name: "runner"}},
			}, demandobserver.CIHealthInput{Enabled: true, Repositories: []demandobserver.CIHealthRepositoryPin{pin}})
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			cycle, err := cihealthsource.ReadCycle(t.Context(), source, []string{"repo"}, now.Add(-time.Hour), now)
			if err != nil || len(cycle.Facts()) == 0 {
				t.Fatalf("fixture did not produce exact timing: %v", err)
			}
			budget := admission.Resources{CPU: 1000, RAM: 1024, Disk: 1024, Runners: 1}
			store, err := admission.OpenSQLite(filepath.Join(dir, "ledger.db"), admission.Config{
				MaxObservationAge: time.Minute, Global: budget,
				Hosts: map[string]admission.Host{"host": {Mode: "disabled", Budget: budget, ObservedAt: now}},
				Pools: map[string]admission.Pool{"pool": {Hosts: []string{"host"}, Budget: budget}},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			snapshot, err := adminview.NewCIHealthSnapshot([]adminview.CIHealthRepository{{Source: source.SourceID(), RepositoryID: pin.GitHubID}})
			if err != nil {
				t.Fatal(err)
			}
			u := &writerJobUsage{source: source, snapshot: snapshot, life: t.Context()}
			if tc.history {
				path := filepath.Join(dir, "history")
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				root, err := os.OpenRoot(path)
				if err != nil {
					t.Fatal(err)
				}
				defer root.Close()
				owner, reviewed, err := cihealthsource.OpenOwnedCycleHistory(t.Context(), source, cihealthsource.OwnedCycleHistoryInput{
					Enabled: true, Root: root, Initialize: true, Workflows: []cihealth.HistoryScope{{Source: source.SourceID(), RepositoryID: pin.GitHubID, WorkflowID: 42}},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer owner.Close()
				u.timing, err = owner.BindBackgroundWithTrends(source, reviewed)
				if err != nil {
					t.Fatal(err)
				}
			}
			active := func(context.Context) bool { return true }
			poll, finishPoll := context.WithCancel(t.Context())
			accepted := u.publishUsageCycle(poll, cycle, active)
			finishPoll()
			if accepted != tc.history || u.historyUnavailable.Load() != (tc.runs == 1 && !tc.history) {
				t.Fatal("cycle without a usable history commit could authorize counter collection")
			}
			token := strings.Repeat("a", 64)
			handler, err := adminview.New(store, token, nil, false)
			if err != nil || handler.SetCIHealthSnapshot(snapshot) != nil {
				t.Fatalf("failed to attach the writer timing snapshot: %v", err)
			}
			dashboard := readOnlyUsageDashboard(handler, token, active)
			req := httptest.NewRequest(http.MethodGet, "https://localhost/admin/api/v1/ci-health", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("X-GARM-CI-Usage", "leased-v1")
			req.Header.Set("X-GARM-CI-Retained-Usage", "leased-v1")
			res := httptest.NewRecorder()
			dashboard.ServeHTTP(res, req)
			body := res.Body.String()
			if strings.Contains(body, `"history":`) != tc.history {
				t.Fatal("history lost with completed acquisition deadline")
			}
			if res.Code != http.StatusOK || !strings.Contains(body, `"repository_id":"41"`) ||
				!strings.Contains(body, `"coverage":"`+tc.coverage+`"`) || strings.Contains(body, `"resource_usage"`) {
				t.Fatalf("verified timing did not survive unavailable counter custody: %d %s", res.Code, body)
			}
		})
	}
}

func TestWriterUsageDashboardFencesPublicationAfterAuthorizedEntry(t *testing.T) {
	alive := true
	h := readOnlyUsageDashboard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		alive = false
		w.Header().Set("Location", "https://fixture.invalid/run")
		_, _ = w.Write([]byte("retained metrics"))
	}), "token", func(context.Context) bool { return alive })
	req := httptest.NewRequest(http.MethodGet, "https://localhost/admin/api/v1/ci-health", nil)
	req.Header.Set("Authorization", "Bearer token")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 || w.Header().Get("Location") != "" {
		t.Fatalf("withdrawn writer published protected response: %d", w.Code)
	}
}
