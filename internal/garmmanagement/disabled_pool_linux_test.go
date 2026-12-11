package garmmanagement

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

func nativeStageSpec() garmapi.DisabledPoolSpec {
	return garmapi.DisabledPoolSpec{ProviderName: "capacity", MaxRunners: 2, Image: "linux", Flavor: "small", Arch: "amd64", Tags: []string{"linux"}}
}

type stageFixture struct {
	returnedPoolIDs       []string
	poolGets              []string
	observationEdit       func(map[string]any)
	delayPost             <-chan struct{}
	entered               chan<- struct{}
	finished              chan<- struct{}
	created               bool
	mu                    sync.Mutex
	posts, gets, reads    int
	postStatus, getStatus int
	badPost               bool
	templateID            uint64
	stockRegistration     bool
	stockReadToken        string
	afterStageRepoRead    func()
	stockRepoRead         func(map[string]any)
	stockRepoBalancer     string
	stockRepoListCount    int
	stockRepoAbsent       bool
	endpoint              string
	trust                 *tls.Config
	failRead              int
	beforePost, beforeGet func()
}

func stageSetup(t *testing.T, enabled ...bool) (*Manager, *Journal, *garmapi.ManagementClient, *stageFixture, string) {
	t.Helper()
	path := filepath.Join(privateJournalDir(t), "stage.db")
	j, err := InitializeJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.Close() })
	f := &stageFixture{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		stageRequest := r.Header.Get("Authorization") == "Bearer private-stage-fixture-token"
		readRequest := f.stockReadToken != "" && r.Header.Get("Authorization") == "Bearer "+f.stockReadToken && r.Method == "GET"
		if !stageRequest && !readRequest {
			t.Error("wrong separate bearer")
			w.WriteHeader(401)
			return
		}
		if f.stockRegistration && r.Method == "GET" && r.URL.Path == "/api/v1/controller" {
			json.NewEncoder(w).Encode(map[string]any{"controller_id": "11111111-1111-4111-8111-111111111111", "version": "v0.2.2"})
			return
		}
		list := readRequest && f.stockRegistration && r.URL.Path == "/api/v1/repositories"
		if r.Method == "GET" && (r.URL.Path == "/api/v1/repositories/"+repoID || list) {
			f.reads++
			if f.reads == f.failRead {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			repo := map[string]any{"id": repoID, "owner": "example", "name": "app", "pool_balancing_type": "roundrobin"}
			if f.stockRegistration {
				end := map[string]any{"name": "reviewed-github", "endpoint_type": "github", "base_url": "https://github.com", "api_base_url": "https://api.github.com"}
				repo["owner"], repo["name"], repo["endpoint"] = "team", "repo", end
				repo["credentials_name"], repo["credentials_id"] = "reviewed-app", 27
				repo["credentials"] = map[string]any{"name": "reviewed-app", "id": 27, "forge_type": "github", "auth-type": "app", "endpoint": end, "updated_at": "2026-01-01T00:00:00Z"}
			}
			if f.stockRepoBalancer != "" {
				repo["pool_balancing_type"] = f.stockRepoBalancer
			}
			if readRequest && f.stockRepoRead != nil {
				f.stockRepoRead(repo)
			}
			if list || (readRequest && f.stockRepoAbsent) {
				w.Header().Set("Content-Type", "application/json")
				if !list {
					w.WriteHeader(http.StatusNotFound)
					json.NewEncoder(w).Encode(map[string]string{"error": "Not Found", "details": "error fetching repository: error fetching repo: not found"})
					return
				}
				q := r.URL.Query()
				if len(q) != 3 || q.Get("owner") != "team" || q.Get("name") != "repo" || q.Get("endpoint") != "reviewed-github" {
					t.Error("unexpected native filter", q)
				}
				rows := make([]map[string]any, f.stockRepoListCount)
				for i := range rows {
					rows[i] = repo
				}
				json.NewEncoder(w).Encode(rows)
				return
			}
			json.NewEncoder(w).Encode(repo)
			if stageRequest && f.afterStageRepoRead != nil {
				f.afterStageRepoRead()
			}
			return
		}
		returnedID := poolID
		poolPath := "/api/v1/repositories/" + repoID + "/pools"
		if r.Method == "POST" && r.URL.Path == poolPath {
			f.posts++
			if len(f.returnedPoolIDs) > 0 {
				if f.posts > len(f.returnedPoolIDs) {
					t.Error("unexpected additional stock pool POST")
					w.WriteHeader(500)
					return
				}
				returnedID = f.returnedPoolIDs[f.posts-1]
			}
			if f.stockRegistration {
				var request struct {
					Enabled  bool
					MinIdle  uint64 `json:"min_idle_runners"`
					Template uint64 `json:"template_id"`
				}
				if json.NewDecoder(r.Body).Decode(&request) != nil || request.Enabled || request.MinIdle != 0 || request.Template != f.templateID {
					t.Error("guided stage exceeded exact disabled stock template")
					w.WriteHeader(400)
					return
				}
			}
			if f.beforePost != nil {
				f.beforePost()
			}
			if f.delayPost != nil {
				if f.entered != nil {
					close(f.entered)
				}
				f.mu.Unlock()
				<-f.delayPost
				f.mu.Lock()
			}
			f.created = true
			if f.finished != nil {
				close(f.finished)
			}
			if f.postStatus != 0 {
				w.WriteHeader(f.postStatus)
				return
			}
		} else if r.Method == "GET" && strings.HasPrefix(r.URL.Path, poolPath+"/") {
			returnedID = strings.TrimPrefix(r.URL.Path, poolPath+"/")
			if returnedID != poolID && !slices.Contains(f.returnedPoolIDs[:min(f.posts, len(f.returnedPoolIDs))], returnedID) {
				t.Error("unexpected exact pool GET", returnedID)
				w.WriteHeader(404)
				return
			}
			f.poolGets = append(f.poolGets, returnedID)
			f.gets++
			if f.beforeGet != nil {
				f.beforeGet()
			}
			if f.getStatus != 0 {
				w.WriteHeader(f.getStatus)
				return
			}
		} else {
			t.Error("unexpected request", r.Method, r.URL.Path)
			w.WriteHeader(404)
			return
		}
		pool := map[string]any{"id": returnedID, "repo_id": repoID, "provider_name": "capacity", "max_runners": 2, "generation": 1, "image": "linux", "flavor": "small", "os_type": "linux", "os_arch": "amd64", "enable_shell": false, "extra_specs": map[string]any{}, "tags": []any{map[string]any{"name": "linux"}}, "endpoint": map[string]any{"name": "disposable-forge"}}
		if f.templateID > 0 {
			pool["template_id"] = f.templateID
		}
		if f.observationEdit != nil && r.Method == "GET" {
			f.observationEdit(pool)
		}
		if f.badPost && r.Method == "POST" {
			pool["enabled"] = true
		}
		json.NewEncoder(w).Encode(pool)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	f.endpoint, f.trust = server.URL, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	client, err := garmapi.NewManagement(garmapi.ManagementConfig{Endpoint: server.URL, Token: "private-stage-fixture-token", Trust: f.trust, Providers: []string{"capacity"}, RepositoryIDs: []string{repoID}, AllowWrites: true, AllowDisabledPoolCreation: len(enabled) == 0 || enabled[0], AllowStockDisabledPoolCreation: len(enabled) > 1 && enabled[1]})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	m, err := New(client, j)
	if err != nil {
		t.Fatal(err)
	}
	return m, j, client, f, path
}
func stageExpected(t *testing.T, c *garmapi.ManagementClient) string {
	t.Helper()
	repo, err := c.Repository(context.Background(), repoID)
	if err != nil {
		t.Fatal(err)
	}
	return repo.Fingerprint
}
func TestDisabledPoolDurableIntentUUIDBeforeReadbackAndNoActivation(t *testing.T) {
	m, j, c, f, _ := stageSetup(t)
	expected := stageExpected(t, c)
	f.beforePost = func() {
		pending, err := j.Pending(context.Background())
		if err != nil || len(pending) != 1 || pending[0].Kind != "repository" || pending[0].Target != repoID || len(pending[0].Result) != 0 {
			t.Error("POST preceded immutable scoped intent")
		}
	}
	f.beforeGet = func() {
		pending, err := j.Pending(context.Background())
		if err != nil || len(pending) != 1 {
			t.Error("missing pending intent")
			return
		}
		var result StagedPool
		if json.Unmarshal(pending[0].Result, &result) != nil || result.PoolID != poolID || result.DisabledReadback || result.RouteInstalled || result.ActivationAllowed {
			t.Error("readback preceded durable UUID or permit forged")
		}
	}
	result, err := m.CreateDisabledPool(context.Background(), requestID, repoID, expected, nativeStageSpec(), "stage disabled pool")
	if err != nil || !result.DisabledReadback || !result.RouteRequired || result.RouteInstalled || result.ActivationAllowed || result.PoolID != poolID {
		t.Fatal("misleading stage result", result, err)
	}
	status, err := m.Status(context.Background())
	if err != nil || status.WriteBlocked {
		t.Fatal("confirmed disabled creation left global barrier")
	}
	audit, err := j.Audit(context.Background(), 0, 100)
	if err != nil || len(audit) != 4 || audit[1].Kind != disabledPoolCreateCaptureEvent ||
		audit[2].Kind != disabledPoolCreateValidatedPostEvent || !bytes.Equal(audit[1].Observation, audit[2].Observation) || audit[3].Kind != "confirmed" {
		t.Fatal("missing durable capture/audit", audit, err)
	}
	calls := f.posts + f.gets + f.reads
	replay, err := m.CreateDisabledPool(context.Background(), requestID, repoID, expected, nativeStageSpec(), "stage disabled pool")
	if err != nil || replay != result || f.posts+f.gets+f.reads != calls {
		t.Fatal("confirmed replay made network call or changed evidence")
	}
	changed := nativeStageSpec()
	changed.MaxRunners++
	if _, err = m.CreateDisabledPool(context.Background(), requestID, repoID, expected, changed, "stage disabled pool"); !errors.Is(err, ErrRequestConflict) || f.posts+f.gets+f.reads != calls {
		t.Fatal("altered replay accepted")
	}
}
func TestDisabledPoolUnknownPreservesKnownUUIDAndBlocksAcrossRestart(t *testing.T) {
	for _, failure := range []string{"lost-ack", "readback-failed", "malformed-ack"} {
		t.Run(failure, func(t *testing.T) {
			m, j, c, f, path := stageSetup(t)
			expected := stageExpected(t, c)
			switch failure {
			case "lost-ack":
				f.postStatus = 500
			case "readback-failed":
				f.getStatus = 500
			case "malformed-ack":
				f.badPost = true
			}
			if _, err := m.CreateDisabledPool(context.Background(), requestID, repoID, expected, nativeStageSpec(), "unknown disabled creation"); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatal("ambiguous POST escaped stop barrier", err)
			}
			lineage := j.Lineage()
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := OpenJournal(path, lineage)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			again, err := New(c, reopened)
			if err != nil {
				t.Fatal(err)
			}
			status, err := again.Status(context.Background())
			if err != nil || !status.WriteBlocked || len(status.Pending) != 1 {
				t.Fatal("restart lost uncertainty")
			}
			var result StagedPool
			if json.Unmarshal(status.Pending[0].Result, &result) != nil {
				t.Fatal("lost outcome record")
			}
			if failure != "lost-ack" && result.PoolID != poolID {
				t.Fatal("known UUID erased")
			}
			if result.DisabledReadback || result.RouteInstalled || result.ActivationAllowed {
				t.Fatal("uncertainty became activation permit")
			}
			before := f.posts
			if _, err = again.CreateDisabledPool(context.Background(), nextID, repoID, expected, nativeStageSpec(), "never repeat POST"); !errors.Is(err, ErrBlocked) || f.posts != before {
				t.Fatal("unknown creation retried")
			}
			if _, err = again.UpdateRepositoryBalancer(context.Background(), nextID, repoID, expected, "pack", "other settings blocked"); !errors.Is(err, ErrBlocked) {
				t.Fatal("creation uncertainty did not share settings barrier", err)
			}
			priorCalls := f.posts + f.gets + f.reads
			priorAudit, err := reopened.Audit(context.Background(), 0, 100)
			if err != nil {
				t.Fatal(err)
			}
			observations, err := again.ReconcilePending(context.Background())
			afterAudit, auditErr := reopened.Audit(context.Background(), 0, 100)
			if !errors.Is(err, ErrBlocked) || observations != nil || f.posts+f.gets+f.reads != priorCalls ||
				auditErr != nil || len(afterAudit) != len(priorAudit) {
				t.Fatal("generic reconciliation queried settings or recorded a misleading CREATE observation", err, auditErr)
			}
			wantTrace := DisabledPoolCreateTraceCaptured
			switch failure {
			case "lost-ack":
				wantTrace = DisabledPoolCreateTraceNoUUID
			case "readback-failed":
				wantTrace = DisabledPoolCreateTracePostValidated
			}
			if got := again.InspectPendingDisabledPoolCreate(context.Background(), requestID, repoID); got != wantTrace ||
				f.posts+f.gets+f.reads != priorCalls {
				t.Fatal("local trace misclassified original response or queried a remote source", got)
			}
			status, _ = again.Status(context.Background())
			if !status.WriteBlocked {
				t.Fatal("GET unlocked unknown POST")
			}
		})
	}
}
func TestDisabledPoolReceiptAuditFailurePreventsReadbackAndStaysPending(t *testing.T) {
	for _, event := range []string{disabledPoolCreateCaptureEvent, disabledPoolCreateValidatedPostEvent} {
		t.Run(event, func(t *testing.T) {
			ctx := t.Context()
			m, j, c, f, _ := stageSetup(t)
			expected := stageExpected(t, c)
			if _, err := j.db.Exec("CREATE TRIGGER fail_receipt BEFORE INSERT ON audit WHEN NEW.kind='" + event + "' BEGIN SELECT RAISE(ABORT,'fixture'); END"); err != nil {
				t.Fatal(err)
			}
			if _, err := m.CreateDisabledPool(ctx, requestID, repoID, expected, nativeStageSpec(), "audit receipt failure"); !errors.Is(err, ErrOutcomeUnknown) || f.posts != 1 || f.gets != 0 {
				t.Fatal("failed durable evidence allowed readback or retry", err)
			}
			status, err := m.Status(ctx)
			if err != nil || !status.WriteBlocked || len(status.Pending) != 1 || status.Pending[0].State != "pending" || len(status.Pending[0].Result) != 0 {
				t.Fatal("evidence transaction failed to roll back with held intent", err)
			}
			audit, err := j.Audit(ctx, 0, 100)
			if err != nil || len(audit) != 1 || audit[0].Kind != "intent_committed" {
				t.Fatal("partial evidence survived transactional failure", err)
			}
			before := f.posts + f.gets + f.reads
			if trace := m.InspectPendingDisabledPoolCreate(ctx, requestID, repoID); trace != DisabledPoolCreateTraceNoUUID ||
				f.posts+f.gets+f.reads != before {
				t.Fatal("uncaptured outcome became a UUID or contacted a source", trace)
			}
		})
	}
}

func TestDisabledPoolOriginalEvidenceRefusesChangedPendingPlan(t *testing.T) {
	ctx := t.Context()
	m, j, c, f, _ := stageSetup(t)
	expected := stageExpected(t, c)
	f.beforePost = func() {
		if _, err := j.db.Exec("UPDATE intents SET desired_json=? WHERE request_id=?", []byte("{}"), requestID); err != nil {
			t.Error("could not change the disposable fixture's local scope", err)
		}
	}
	if _, err := m.CreateDisabledPool(ctx, requestID, repoID, expected, nativeStageSpec(), "changed canonical plan"); !errors.Is(err, ErrOutcomeUnknown) || f.posts != 1 || f.gets != 0 {
		t.Fatal("original evidence attached to mismatched pending plan or dispatched GET", err)
	}
	status, err := m.Status(ctx)
	if err != nil || !status.WriteBlocked || len(status.Pending) != 1 || len(status.Pending[0].Result) != 0 {
		t.Fatal("mismatched plan recorded evidence or escaped the stop barrier", err)
	}
	if got := m.InspectPendingDisabledPoolCreate(ctx, requestID, repoID); got != DisabledPoolCreateTraceUnverified {
		t.Fatal("mismatched plan manufactured original provenance", got)
	}
}

func TestDisabledPoolStockOriginalEvidenceRequiresExactProductionClient(t *testing.T) {
	for _, wrapped := range []bool{false, true} {
		name := "concrete"
		if wrapped {
			name = "wrapper"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			m, j, c, f, _ := stageSetup(t, false, true)
			if wrapped {
				// Even embedding the concrete authenticated client cannot grant
				// a wrapper's own claimed origin a durable validation marker.
				var err error
				m, err = New(struct{ *garmapi.ManagementClient }{c}, j)
				if err != nil {
					t.Fatal(err)
				}
			}
			f.getStatus, f.templateID = 503, 42
			spec := nativeStageSpec()
			spec.TemplateID = f.templateID
			expected := stageExpected(t, c)
			if _, err := m.CreateDisabledPool(ctx, requestID, repoID, expected, spec, "stock fixture"); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatal("failed readback confirmed the original operation", err)
			}
			want := DisabledPoolCreateTracePostValidated
			if wrapped {
				want = DisabledPoolCreateTraceCaptured
			}
			if trace := m.InspectPendingDisabledPoolCreate(ctx, requestID, repoID); trace != want {
				t.Fatal("incorrect original stock provenance", trace)
			}
			if _, err := m.CreateDisabledPool(ctx, requestID, repoID, expected, spec, "stock fixture"); !errors.Is(err, ErrBlocked) || f.posts != 1 || f.gets != 1 {
				t.Fatal("validated POST evidence gave replay authority", err)
			}
		})
	}
}

func TestDisabledPoolFoundationOffDoesNotReadOrJournal(t *testing.T) {
	m, j, _, f, _ := stageSetup(t, false)
	if _, err := m.CreateDisabledPool(context.Background(), requestID, repoID, fingerprint, nativeStageSpec(), "disabled foundation"); !errors.Is(err, garmapi.ErrManagementDisabled) {
		t.Fatal(err)
	}
	history, err := j.History(context.Background(), 0, 10)
	if err != nil || len(history) != 0 || f.posts != 0 || f.gets != 0 || f.reads != 0 {
		t.Fatal("disabled feature performed work")
	}
}

func TestDisabledPoolCanceledCallerDoesNotFenceDelayedPOST(t *testing.T) {
	m, j, c, f, _ := stageSetup(t)
	expected := stageExpected(t, c)
	release, entered, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	f.delayPost = release
	f.entered = entered
	f.finished = finished
	var once sync.Once
	defer once.Do(func() { close(release) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := m.CreateDisabledPool(ctx, requestID, repoID, expected, nativeStageSpec(), "delayed accepted POST")
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("POST did not enter")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled caller stuck")
	}
	another, err := New(c, j)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := another.CreateDisabledPool(context.Background(), nextID, repoID, expected, nativeStageSpec(), "must not duplicate delayed POST"); !errors.Is(err, ErrBlocked) {
		t.Fatal("unknown POST was bypassed", err)
	}
	once.Do(func() { close(release) })
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("old admitted POST did not finish")
	}
	f.mu.Lock()
	committed, posts := f.created, f.posts
	f.mu.Unlock()
	if !committed || posts != 1 {
		t.Fatal("delayed-commit fixture or no-retry invariant failed")
	}
	status, err := another.Status(context.Background())
	if err != nil || !status.WriteBlocked {
		t.Fatal("late response unlocked writer")
	}
}
func TestDisabledPoolCapturedUUIDSurvivesInspectionBackupWithoutActivation(t *testing.T) {
	m, j, c, f, _ := stageSetup(t)
	expected := stageExpected(t, c)
	f.getStatus = 500
	if _, err := m.CreateDisabledPool(context.Background(), requestID, repoID, expected, nativeStageSpec(), "capture before failed readback"); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	archive := filepath.Join(privateJournalDir(t), "stage.backup")
	info, err := j.Backup(context.Background(), archive)
	if err != nil || info.Pending != 1 {
		t.Fatal("backup lost unknown CREATE", err)
	}
	restored := filepath.Join(privateJournalDir(t), "stage.inspection")
	info, err = RestoreInspection(context.Background(), archive, restored, j.Lineage())
	if err != nil || info.Pending != 1 {
		t.Fatal("inspection lost pending", err)
	}
	if active, err := OpenJournal(restored, j.Lineage()); err == nil {
		active.Close()
		t.Fatal("inspection became active mutation journal")
	}
}

type heldStageRepository struct {
	changedFingerprint string
	*garmapi.ManagementClient
	entered chan struct{}
	release <-chan struct{}
	once    sync.Once
}

func (r *heldStageRepository) Repository(ctx context.Context, id string) (garmapi.ManagedRepository, error) {
	r.once.Do(func() {
		close(r.entered)
		select {
		case <-r.release:
		case <-ctx.Done():
		}
	})
	result, err := r.ManagementClient.Repository(ctx, id)
	if r.changedFingerprint != "" {
		result.Fingerprint = r.changedFingerprint
	}
	return result, err
}
func TestDisabledPoolAtomicBeginReplayAcrossManagersNeverPostsTwice(t *testing.T) {
	first, j, c, f, path := stageSetup(t)
	expected := stageExpected(t, c)
	secondJournal, err := OpenJournal(path, j.Lineage())
	if err != nil {
		t.Fatal(err)
	}
	defer secondJournal.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	held := &heldStageRepository{ManagementClient: c, entered: entered, release: release}
	second, err := New(held, secondJournal)
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		result StagedPool
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := second.CreateDisabledPool(context.Background(), requestID, repoID, expected, nativeStageSpec(), "same creation intent")
		done <- outcome{result, err}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("second manager did not pass early replay")
	}
	a, err := first.CreateDisabledPool(context.Background(), requestID, repoID, expected, nativeStageSpec(), "same creation intent")
	if err != nil {
		t.Fatal(err)
	}
	once.Do(func() { close(release) })
	select {
	case b := <-done:
		if b.err != nil || a != b.result {
			t.Fatalf("atomic begin did not replay original confirmation: %+v %v", b.result, b.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("held manager stuck")
	}
	f.mu.Lock()
	posts, gets := f.posts, f.gets
	f.mu.Unlock()
	if posts != 1 || gets != 1 {
		t.Fatalf("atomic replay dispatched more traffic: POSTs=%d readbacks=%d", posts, gets)
	}
	status, err := second.Status(context.Background())
	if err != nil || status.WriteBlocked {
		t.Fatal("confirmed replay changed journal state")
	}
}

func TestDisabledPoolConfirmationDuringPreflightOverridesStaleRead(t *testing.T) {
	first, j, c, f, path := stageSetup(t)
	expected := stageExpected(t, c)
	secondJournal, err := OpenJournal(path, j.Lineage())
	if err != nil {
		t.Fatal(err)
	}
	defer secondJournal.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	held := &heldStageRepository{ManagementClient: c, entered: entered, release: release, changedFingerprint: fingerprint}
	second, err := New(held, secondJournal)
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		result StagedPool
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := second.CreateDisabledPool(context.Background(), requestID, repoID, expected, nativeStageSpec(), "same creation intent")
		done <- outcome{result, err}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("second manager did not pass early replay")
	}
	a, err := first.CreateDisabledPool(context.Background(), requestID, repoID, expected, nativeStageSpec(), "same creation intent")
	if err != nil {
		t.Fatal(err)
	}
	once.Do(func() { close(release) })
	select {
	case b := <-done:
		if b.err != nil || a != b.result {
			t.Fatalf("atomic begin did not replay original confirmation: %+v %v", b.result, b.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("held manager stuck")
	}
	f.mu.Lock()
	posts, gets := f.posts, f.gets
	f.mu.Unlock()
	if posts != 1 || gets != 1 {
		t.Fatalf("atomic replay dispatched more traffic: POSTs=%d readbacks=%d", posts, gets)
	}
	status, err := second.Status(context.Background())
	if err != nil || status.WriteBlocked {
		t.Fatal("confirmed replay changed journal state")
	}
}

func TestDisabledPoolConfirmedMissingReplayCannotBeMistakenForNewIntent(t *testing.T) {
	m, j, c, f, _ := stageSetup(t)
	expected := stageExpected(t, c)
	if _, err := m.CreateDisabledPool(context.Background(), requestID, repoID, expected, nativeStageSpec(), "confirmed record integrity"); err != nil {
		t.Fatal(err)
	}
	var hash string
	if err := j.db.QueryRow("SELECT request_hash FROM intents WHERE request_id=?", requestID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if _, err := j.db.Exec("UPDATE intents SET result_json=NULL WHERE request_id=?", requestID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := j.replay(context.Background(), requestID, hash); !errors.Is(err, ErrJournal) {
		t.Fatal("missing result accepted by early replay")
	}
	if _, err := j.begin(context.Background(), Intent{RequestID: requestID}, hash, expected); !errors.Is(err, ErrJournal) {
		t.Fatal("confirmed missing result mistaken for new pending write")
	}
	if f.posts != 1 {
		t.Fatal("damaged replay caused another POST")
	}
}

func TestStockDisabledPoolKeepsProtocolAndTemplatesAcrossReplay(t *testing.T) {
	manager, journal, client, fixture, path := stageSetup(t, false, true)
	ctx := t.Context()
	spec := nativeStageSpec()
	spec.TemplateID = 12
	fixture.templateID = spec.TemplateID
	expected := stageExpected(t, client)
	result, err := manager.CreateDisabledPool(ctx, requestID, repoID, expected, spec, "stage stock disabled pool")
	if err != nil || result.Protocol != garmapi.StockDisabledPoolProtocol || !result.DisabledReadback ||
		!result.RouteRequired || result.RouteInstalled || result.ActivationAllowed {
		t.Fatalf("invalid stock result: %+v %v", result, err)
	}
	facts, err := manager.ConfirmedDisabledPool(ctx, requestID)
	if err != nil || facts.Protocol != garmapi.StockDisabledPoolProtocol || facts.TemplateID != spec.TemplateID ||
		facts.PoolID != result.PoolID || facts.Enabled {
		t.Fatalf("invalid stock creation evidence: %+v %v", facts, err)
	}
	calls := fixture.posts + fixture.gets + fixture.reads
	reopened, err := OpenJournal(path, journal.Lineage())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	manager, err = New(client, reopened)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := manager.CreateDisabledPool(ctx, requestID, repoID, expected, spec, "stage stock disabled pool")
	if err != nil || replayed != result || fixture.posts+fixture.gets+fixture.reads != calls {
		t.Fatalf("exact restart replay dispatched or changed the result: %+v %v", replayed, err)
	}
	changed := spec
	changed.TemplateID = 0
	if _, err := manager.CreateDisabledPool(ctx, requestID, repoID, expected, changed, "stage stock disabled pool"); !errors.Is(err, ErrRequestConflict) || fixture.posts+fixture.gets+fixture.reads != calls {
		t.Fatalf("changed protocol replay reached stock GARM: %v", err)
	}
}

func TestStockDisabledPoolRejectsFailedSecondReadBeforePOST(t *testing.T) {
	manager, journal, client, fixture, _ := stageSetup(t, false, true)
	ctx := t.Context()
	spec := nativeStageSpec()
	spec.TemplateID = 12
	fixture.templateID = spec.TemplateID
	expected := stageExpected(t, client)
	fixture.failRead = fixture.reads + 2
	if _, err := manager.CreateDisabledPool(ctx, requestID, repoID, expected, spec, "stage stock disabled pool"); !errors.Is(err, garmapi.ErrManagementNotDispatched) {
		t.Fatalf("a proven pre-POST failure was classified as unknown: %v", err)
	}
	if fixture.posts != 0 || fixture.gets != 0 || fixture.reads != fixture.failRead {
		t.Fatal("failed preflight did not stop before dispatch")
	}
	status, err := manager.Status(ctx)
	if err != nil || status.WriteBlocked {
		t.Fatalf("a proven pre-POST failure left a pending operation: %+v %v", status, err)
	}
	audit, err := journal.Audit(ctx, 0, 100)
	if err != nil || len(audit) != 2 || audit[len(audit)-1].Kind != "rejected" {
		t.Fatalf("missing definitive non-dispatch audit: %+v %v", audit, err)
	}
}
