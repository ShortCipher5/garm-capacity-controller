package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
)

type fixtureResourceReader func(context.Context, time.Time, []cihealthsource.HistoryExpectation) (context.Context, cihealth.WorkflowResourceSelection, error)

func (r fixtureResourceReader) ReadWorkflowSelection(ctx context.Context, at time.Time, scopes []cihealthsource.HistoryExpectation) (context.Context, cihealth.WorkflowResourceSelection, error) {
	return r(ctx, at, scopes)
}

// Actual timing HTTP reader -> durable retained membership -> real admin router.
// Only the qualified producer is synthetic. It is never registered in serve().
func TestGatewayWorkflowResourceHandoff(t *testing.T) {
	for _, mode := range []string{"published", "unmeasured", "stock", "foreign-workflow", "stale-cursor", "source-error", "source-panic", "stalled-source", "no-enrollment", "cancelled-enrollment", "wrong-job", "partial-cycle", "history-detached"} {
		t.Run(mode, func(t *testing.T) {
			f := newCIHistoryFixture(t)
			conf := testReviewShape()
			conf.EnableCIWorkflowResources = true
			runtimeShape, err := buildCIHealth(conf, &f.demand)
			if err != nil || runtimeShape.sizing == nil {
				t.Fatal(err)
			}
			defer runtimeShape.close()
			f.runtime.sizing = runtimeShape.sizing
			if err := f.runtime.attachOwnedHistoryWithTrends(f.owned, f.expect); err != nil {
				t.Fatal(err)
			}
			f.mode.Store(11)
			enroll, revoke := context.WithCancel(t.Context())
			defer revoke()
			entered, release, sourceReturned := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()
			var readsFromUsage atomic.Int32
			if mode != "stock" {
				reader := fixtureResourceReader(func(read context.Context, at time.Time, scopes []cihealthsource.HistoryExpectation) (context.Context, cihealth.WorkflowResourceSelection, error) {
					if count := readsFromUsage.Add(1); mode == "stalled-source" && count == 1 {
						close(entered)
						defer close(sourceReturned)
						<-release // The producer deliberately ignores its read context.
					}
					if len(scopes) != 1 || scopes[0].Scope.WorkflowID != 622 || scopes[0].Cursor.Revision != 1 {
						t.Error("not limited to actually observed scope", scopes)
						return nil, cihealth.WorkflowResourceSelection{}, errors.New("unexpected fixture scope")
					}
					if _, ok := read.Deadline(); !ok {
						t.Error("unbounded read")
						return nil, cihealth.WorkflowResourceSelection{}, errors.New("unbounded fixture read")
					}
					k := cihealth.WorkflowResourceKey{Scope: cihealth.TrendScope(scopes[0].Scope), JobDefinition: "build", DefinitionDigest: strings.Repeat("b", 64), Runner: cihealth.SizingCohortIdentity{Profile: "small", Revision: "v1"}}
					job := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: k.Scope.Source, RepositoryID: 621, WorkflowID: 622, RunID: 623, Attempt: 1}, JobID: 700}
					shape := cihealth.JobSizingShape{CPUMilli: 2000, RAMBytes: 4 << 30}
					window := cihealth.JobResourceScope{Job: job, RunnerIncarnation: "disposable-fixture", StartedAt: f.fixtureJobStart, EndAt: f.fixtureJobStart.Add(10 * time.Second), AsOf: at, MaxGap: 30 * time.Second}
					pt := cihealth.JobResourceSample{Job: job, RunnerIncarnation: window.RunnerIncarnation, At: window.StartedAt, CPUTimeNanos: cihealth.ResourceValue{Known: true}, RAMBytes: cihealth.ResourceValue{Known: true, Value: 1 << 30}}
					end := pt
					end.At = window.EndAt
					end.CPUTimeNanos.Value = 5e9
					m, err := cihealth.SummarizeJobResources(window, []cihealth.JobResourceSample{pt, end})
					if err != nil {
						t.Error(err)
						return nil, cihealth.WorkflowResourceSelection{}, err
					}
					matrix := cihealth.DocumentedMatrix()
					matrix.Sources = append(matrix.Sources, cihealth.AttributionCapability{Class: "qualified-test-fixture", Proves: []cihealth.AttributionFact{cihealth.FactProcessEpoch, cihealth.FactProviderOriginJoin, cihealth.FactExclusiveJobWindow}})
					if mode == "wrong-job" {
						job.JobID++
					}
					sel := cihealth.WorkflowResourceSelection{Key: k, Shape: shape, Cursor: scopes[0].Cursor, Reviewed: true, Coverage: cihealth.TrendCoverageComplete, Capabilities: matrix, Window: cihealth.JobSizingReviewWindow{AsOf: at, From: at.Add(-time.Hour), LatestCompletionMaxAge: time.Hour}, Executions: map[cihealth.JobKey]cihealth.WorkflowExecutionEvidence{job: {Key: k, Shape: shape, RiskKnown: true, Usage: &cihealth.VerifiedJobUsageRecord{Job: job, State: cihealth.VerifiedUsageVerified, Measured: &m, AsOf: at}}}}
					switch mode {
					case "unmeasured":
						e := sel.Executions[job]
						e.Usage = nil
						sel.Executions[job] = e
					case "foreign-workflow":
						sel.Key.Scope.WorkflowID++
					case "stale-cursor":
						sel.Cursor.Revision++
					case "source-error":
						return nil, sel, errors.New("fixture unavailable")
					case "source-panic":
						panic("fault in the optional fixture")
					case "no-enrollment":
						return context.Background(), sel, nil
					case "cancelled-enrollment":
						revoke()
					}
					return enroll, sel, nil
				})
				if f.runtime.attachWorkflowResourceSource(reader) != nil || readsFromUsage.Load() != 0 {
					t.Fatal("source attachment failed or called the producer before a timing cycle")
				}
			}
			token := strings.Repeat("a", 64)
			dir := t.TempDir()
			path := filepath.Join(dir, "read.token")
			if err := os.WriteFile(path, []byte(token), 0600); err != nil {
				t.Fatal(err)
			}
			b := admission.Resources{CPU: 1, RAM: 1, Runners: 1}
			store, err := admission.OpenSQLite(filepath.Join(dir, "ledger"), admission.Config{Global: b, Hosts: map[string]admission.Host{"a": {Budget: b, Mode: "enabled", ObservedAt: time.Now()}}, Pools: map[string]admission.Pool{"pool": {Budget: b, Hosts: []string{"a"}}}, MaxObservationAge: time.Minute})
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			cfg := &adminConfiguration{Listen: "127.0.0.1:0", TLS: credentials(t).serverFiles, TokenFile: path}
			srv, closeServer, err := newAdminServerWithSources(cfg, store, false, adminStartupSources{ciHealth: f.runtime.snapshot, ciSizing: f.runtime.sizing})
			if err != nil {
				t.Fatal(err)
			}
			defer closeServer()
			request := func(token, suffix string) (int, string) {
				req := httptest.NewRequest("GET", "https://127.0.0.1/admin/api/v1/ci-health"+suffix, nil)
				req.Header.Set("Authorization", "Bearer "+token)
				req.Header.Set("X-GARM-CI-Usage", "leased-v1")
				r := httptest.NewRecorder()
				srv.Handler.ServeHTTP(r, req)
				return r.Code, r.Body.String()
			}
			read := func(token string) (int, string) { return request(token, "/sizing") }
			if mode == "stalled-source" {
				cycle := make(chan bool, 1)
				go func() { cycle <- f.runtime.runCycle(t.Context()) }()
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					t.Fatal("timing cycle never reached the qualified local reader")
				}
				select {
				case passed := <-cycle:
					if !passed || f.runtime.activeHistory() == nil || !f.runtime.resourceBusy.Load() {
						t.Fatal("stalled resource source invalidated timing or surrendered its only slot")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("uncancelable local reader blocked the timing worker")
				}
				// A new, positive timing commit must continue while the first
				// worker is stuck, without spawning another resource reader.
				reads := f.reads.Load()
				if !f.runtime.runCycle(t.Context()) || f.runtime.activeHistory() == nil || f.reads.Load() <= reads || readsFromUsage.Load() != 1 {
					t.Fatal("a later timing cycle failed or started a second resource reader")
				}
				if _, body := read(token); !strings.Contains(body, `"state":"unavailable"`) || strings.Contains(body, `"job":"700"`) {
					t.Fatal("stalled source exposed a measurement", body)
				}
				closed := make(chan struct{})
				go func() { defer close(closed); f.runtime.close() }()
				select {
				case <-closed:
				case <-time.After(5 * time.Second):
					t.Fatal("shutdown waited for the stalled optional source")
				}
				unblock()
				select {
				case <-sourceReturned:
				case <-time.After(5 * time.Second):
					t.Fatal("released source did not return")
				}
				until := time.After(5 * time.Second)
				for f.runtime.resourceBusy.Load() {
					select {
					case <-until:
						t.Fatal("returned source did not surrender its slot")
					case <-time.After(time.Millisecond):
					}
				}
				if _, body := read(token); !strings.Contains(body, `"state":"unavailable"`) || strings.Contains(body, `"job":"700"`) {
					t.Fatal("the late callback revived withdrawn data", body)
				}
				return
			}
			if !f.runtime.runCycle(t.Context()) || f.runtime.activeHistory() == nil {
				t.Fatal("measurement failure invalidated timing")
			}
			reads := f.reads.Load()
			status, body := read(token)
			if status != 200 {
				t.Fatal(status, body)
			}
			if code, _ := read(""); code != http.StatusUnauthorized {
				t.Fatal("read bypass", code)
			}
			if f.reads.Load() != reads {
				t.Fatal("HTTP triggered collection")
			}
			if mode == "stock" {
				if !strings.Contains(body, "no_qualified_workflow_resource_source") || strings.Contains(body, "cpu_average") {
					t.Fatal(body)
				}
				f.runtime.close()
				if _, closed := read(token); strings.Contains(closed, "reason") {
					t.Fatal("owner close retained status")
				}
				return
			}
			if mode == "unmeasured" {
				if !strings.Contains(body, `"job":"700"`) || !strings.Contains(body, `"cpu_peak_milli":null`) ||
					!strings.Contains(body, `"ram_peak_bytes":null`) || strings.Contains(body, `"cpu_average":`) ||
					!strings.Contains(body, `"baseline":0`) || !strings.Contains(body, `"warnings":[]`) {
					t.Fatal("known completion needs explicit missing usage, not zero or an omitted job", body)
				}
				return
			}
			if mode != "published" && mode != "partial-cycle" && mode != "history-detached" {
				if !strings.Contains(body, `"state":"unavailable"`) {
					t.Fatal(mode, body)
				}
				return
			}
			if !strings.Contains(body, `"job":"700"`) || !strings.Contains(body, `"cpu_average":"500"`) || !strings.Contains(body, `"cpu_peak_milli":"500"`) || !strings.Contains(body, `"ram_peak_bytes":"1073741824"`) || strings.Contains(body, `"disk_peak":`) {
				t.Fatal("published not exact", body)
			}
			if mode == "history-detached" {
				if code, timing := request(token, ""); code != 200 || !strings.Contains(timing, `"history":`) ||
					!strings.Contains(timing, `"700"`) || strings.Contains(timing, `"usage":`) {
					t.Fatal("expected retained history and plain timing, with no qualified usage sidecar", timing)
				}
				f.runtime.disableHistory()
				if code, timing := request(token, ""); code != 200 || strings.Contains(timing, `"history":`) ||
					!strings.Contains(timing, `"700"`) || strings.Contains(timing, `"usage":`) {
					t.Fatal("history detachment failed to preserve plain timing only", timing)
				}
			} else if mode == "partial-cycle" {
				f.mode.Store(1)
				f.runtime.runCycle(t.Context())
			} else {
				revoke()
			}
			if _, body := read(token); !strings.Contains(body, `"state":"unavailable"`) || strings.Contains(body, `"job":"700"`) {
				t.Fatal("stale measurements", body)
			}
		})
	}
}

func TestWorkflowResourceOptInRequiresRetainedHistory(t *testing.T) {
	c := testReviewShape()
	c.EnableCIWorkflowResources = true
	c.EnableCIHealthHistory = false
	if validateCIHealthConfiguration(c) == nil {
		t.Fatal("resources alone accepted")
	}
}

func TestWorkflowResourceOptInIsNotAnObserverOnlyMode(t *testing.T) {
	flags := flag.NewFlagSet("observer-scope", flag.ContinueOnError)
	path := flags.String("observer-config", "", "")
	_ = flags.Bool("allow-ci-health-workflow-resources", false, "")
	if err := flags.Parse([]string{"--observer-config", "fixture", "--allow-ci-health-workflow-resources"}); err != nil {
		t.Fatal(err)
	}
	if selected, valid := observerModeSelection(flags, *path); !selected || valid {
		t.Fatal("the full-gateway resource opt-in was accepted by observer-only mode")
	}
}

func TestWorkflowResourceStartupRequiresExplicitReviewedOwner(t *testing.T) {
	f := newCIHistoryFixture(t)
	c := testReviewShape()
	var calls atomic.Int32
	owner := fixtureResourceReader(func(context.Context, time.Time, []cihealthsource.HistoryExpectation) (context.Context, cihealth.WorkflowResourceSelection, error) {
		calls.Add(1)
		return nil, cihealth.WorkflowResourceSelection{}, errors.New("fixture has no live records")
	})
	sources := gatewayStartupSources{workflowResources: owner}
	if err := serveWithStartupSources(t.Context(), c, false, false, sources); err != errCIHealthConfiguration {
		t.Fatalf("source was accepted without sizing opt-in on the real serving path: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := serveOnListenersWithStartupSources(t.Context(), c, false, false, listener, nil, sources); err != errCIHealthConfiguration {
		t.Fatalf("prebound serving path bypassed the explicit sizing opt-in: %v", err)
	}
	c.EnableCIWorkflowResources = true
	sizing, err := buildCIHealth(c, &f.demand)
	if err != nil {
		t.Fatal(err)
	}
	defer sizing.close()
	f.runtime.sizing = sizing.sizing
	if f.runtime.attachWorkflowResourceSource(owner) == nil {
		t.Fatal("owner attached before an independently reviewed history")
	}
	if err := f.runtime.attachOwnedHistoryWithTrends(f.owned, f.expect); err != nil {
		t.Fatal(err)
	}
	if f.runtime.attachWorkflowResourceSource(owner) != nil || calls.Load() != 0 {
		t.Fatal("qualified typed startup owner was rejected or read during attachment")
	}
	if f.runtime.attachWorkflowResourceSource(owner) == nil {
		t.Fatal("second attachment could replace the owner")
	}
	attached := f.runtime.resourceSource.Load()
	f.runtime.disableHistory()
	if f.runtime.resourceSource.Load() != nil || f.runtime.attachWorkflowResourceSource(owner) == nil || calls.Load() != 0 {
		t.Fatal("history revocation failed to detach or fenced owner revived")
	}
	if f.runtime.publishWithAttachedWorkflowOwner(attached, func() error {
		calls.Add(1)
		return nil
	}) || calls.Load() != 0 {
		t.Fatal("a late prepared candidate crossed history detachment")
	}
}

func reviewedWorkflowSourceFixture(t *testing.T, f *ciHistoryFixture, files string) (*ciHealthConfiguration, string) {
	t.Helper()
	dir := testReviewDirectory(t)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	seed, err := cihealth.OpenHistory(t.Context(), cihealth.HistoryInput{Enabled: true, Root: root, Initialize: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, testHistorySnapshot))
	if err != nil {
		t.Fatal(err)
	}
	review := testReviewPin(t, dir)
	scope := f.expect[0].Scope
	zero := int64(0)
	review.SourceID = scope.Source
	review.SnapshotSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	review.Workflows = []ciHealthHistoryScope{{RepositoryID: scope.RepositoryID, WorkflowID: scope.WorkflowID, Revision: &zero, Checkpoint: &zero}}
	raw, err = json.Marshal(f.demand)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(files, "workflow-timing.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return &ciHealthConfiguration{Repositories: f.startup.CIHealth.Repositories, History: &review}, path
}
