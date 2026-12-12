// Disposable GitHub Actions read fixture behind the production reader,
// private history store, and authenticated operator dashboard.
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
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

func browserWorkflows(dir string, handler *adminview.Handler) (func(), error) {
	const firstID int64 = 9007199254740993
	started := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Minute)
	var repositories []demandrepair.Repository
	var pins []demandobserver.CIHealthRepositoryPin
	names := []string{"build", "test"}
	for i, name := range names {
		repositories = append(repositories, demandrepair.Repository{GarmID: name, Host: "github.example", Owner: "fixture", Name: name})
		pins = append(pins, demandobserver.CIHealthRepositoryPin{GarmID: name, GitHubID: firstID + int64(i)})
	}
	gh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer browser-fixture-read" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		for i, name := range names {
			repoID := pins[i].GitHubID
			base := "/repos/fixture/" + name
			repo := map[string]any{"id": repoID, "full_name": "fixture/" + name}
			runID := int64(100 + i)
			run := map[string]any{"id": runID, "workflow_id": 81 + i, "run_attempt": 2, "repository": repo, "created_at": started.Add(-time.Minute), "status": "completed", "conclusion": "success"}
			attempt := fmt.Sprintf("%s/actions/runs/%d/attempts/2", base, runID)
			var response any
			switch r.URL.Path {
			case base:
				response = repo
			case base + "/actions/runs":
				rows := []map[string]any{}
				if r.URL.Query().Get("status") == "" {
					rows = append(rows, run)
				}
				response = map[string]any{"total_count": len(rows), "workflow_runs": rows}
			case attempt:
				response = run
			case attempt + "/jobs":
				job := map[string]any{"id": repoID + 20, "run_id": runID, "run_attempt": 2, "status": "completed", "conclusion": "success", "started_at": started,
					"completed_at": started.Add(time.Duration(5+i) * time.Second)}
				response = map[string]any{"total_count": 1, "jobs": []map[string]any{job}}
			default:
				continue
			}
			_ = json.NewEncoder(w).Encode(response)
			return
		}
		http.NotFound(w, r)
	}))
	ctx, cancel := context.WithCancel(context.Background())
	var source *demandobserver.CIHealthSource
	var history *cihealthsource.OwnedCycleHistory
	done := make(chan struct{})
	running := false
	closeAll := func() {
		cancel()
		if running {
			<-done
		}
		if history != nil {
			_ = history.Close()
		}
		if source != nil {
			source.Close()
		}
		gh.Close()
	}
	ok := false
	defer func() {
		if !ok {
			closeAll()
		}
	}()
	ca, key := filepath.Join(dir, "workflow-ca.pem"), filepath.Join(dir, "workflow-token")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gh.Certificate().Raw}), 0600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(key, []byte("browser-fixture-read"), 0600); err != nil {
		return nil, err
	}
	var err error
	source, err = demandobserver.NewCIHealthSource(demandobserver.Config{Enabled: true, IntervalSeconds: 60, MaxBackoffSeconds: 60, InitialFrom: started,
		CheckpointPath: "unused", GitHubEndpoint: gh.URL, GitHubAuthority: "github.example", GitHubCAFile: ca, GitHubTokenFile: key, Repositories: repositories},
		demandobserver.CIHealthInput{Enabled: true, Repositories: pins})
	if err != nil {
		return nil, err
	}
	var approved []adminview.CIHealthRepository
	var scopes []cihealth.HistoryScope
	for i, pin := range pins {
		approved = append(approved, adminview.CIHealthRepository{Source: source.SourceID(), RepositoryID: pin.GitHubID})
		scopes = append(scopes, cihealth.HistoryScope{Source: source.SourceID(), RepositoryID: pin.GitHubID, WorkflowID: 81 + int64(i)})
	}
	snapshot, err := adminview.NewCIHealthSnapshot(approved)
	if err != nil {
		return nil, err
	}
	rootDir := filepath.Join(dir, "workflow-history")
	if err = os.Mkdir(rootDir, 0700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var expected []cihealthsource.HistoryExpectation
	history, expected, err = cihealthsource.OpenOwnedCycleHistory(ctx, source, cihealthsource.OwnedCycleHistoryInput{Enabled: true, Root: root, Initialize: true, Workflows: scopes})
	if err != nil {
		return nil, err
	}
	background, err := history.BindBackgroundWithTrends(source, expected)
	if err != nil {
		return nil, err
	}
	publish := func() error {
		end := time.Now().UTC().Truncate(time.Second)
		cycle, err := cihealthsource.ReadCycle(ctx, source, names, end.Add(-24*time.Hour), end)
		if err != nil {
			return err
		}
		if cycle.State() != cihealthsource.CycleObserved || len(cycle.Facts()) != len(names) {
			return fmt.Errorf("workflow fixture returned an incomplete cycle")
		}
		if _, err := background.PersistCycle(ctx, cycle); err != nil {
			return err
		}
		if err := snapshot.PublishLiveTiming(cycle, source); err != nil {
			return err
		}
		trends, err := background.SummarizeObservedTrends(ctx, cycle)
		if err != nil {
			return err
		}
		return snapshot.PublishRetainedTrends(trends)
	}
	if err = publish(); err != nil {
		return nil, err
	}
	if err = handler.SetCIHealthSnapshot(snapshot); err != nil {
		return nil, err
	}
	running, ok = true, true
	go func() {
		defer close(done)
		defer snapshot.Stop()
		timer := time.NewTicker(time.Minute)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if err := publish(); err != nil {
					snapshot.Withdraw()
				}
			}
		}
	}()
	return closeAll, nil
}
