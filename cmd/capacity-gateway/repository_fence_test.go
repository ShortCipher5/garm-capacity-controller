package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

const (
	fenceFixtureRepo  = "11111111-1111-4111-8111-111111111111"
	fenceFixturePool  = "22222222-2222-4222-8222-222222222222"
	fenceFixtureGroup = "33333333-3333-4333-8333-333333333333"
	fenceFixtureStage = "44444444-4444-4444-8444-444444444444"
)

type fenceTestGarmRuntime struct{ adminview.GarmManager }

func (fenceTestGarmRuntime) StockRepositoryEnrollmentEnabled() bool { return true }
func (fenceTestGarmRuntime) ReviewStockRepository(context.Context, int64) (garmmanagement.StockRepositoryReview, error) {
	return garmmanagement.StockRepositoryReview{}, nil
}
func (fenceTestGarmRuntime) ConfirmStockRepository(context.Context, int64, string, bool) (garmmanagement.RepositoryEnrollment, error) {
	return garmmanagement.RepositoryEnrollment{}, nil
}
func (fenceTestGarmRuntime) StageStockRepositoryPool(context.Context, int64, string, bool) (garmmanagement.StockRepositoryPoolProof, error) {
	return garmmanagement.StockRepositoryPoolProof{}, nil
}
func (fenceTestGarmRuntime) RecordStockRepositoryBudget(context.Context, garmmanagement.StockRepositoryPoolProof, int64) error {
	return nil
}
func (fenceTestGarmRuntime) RecordStockRepositoryPoolEnable(context.Context, garmmanagement.StockRepositoryPoolProof, string, int64) (garmmanagement.Intent, error) {
	return garmmanagement.Intent{}, nil
}
func (fenceTestGarmRuntime) WithReviewedStockBudget(_ context.Context, id int64, rev string, cb func(admission.RepositoryPoolTarget) error) error {
	return cb(admission.RepositoryPoolTarget{Repository: fenceFixtureRepo, Pool: fenceFixturePool, Group: fenceFixtureGroup, Stage: fenceFixtureStage, GitHubID: id, Recipe: rev, StagedRevision: 1, MaxRunners: 4, Management: strings.Repeat("a", 64), Journal: strings.Repeat("b", 64), WorkflowLabelsDigest: strings.Repeat("d", 64), Provider: "capacity"})
}

type fixtureFence struct{ calls int }

func (f *fixtureFence) WithQualifiedPool(_ context.Context, target admission.RepositoryPoolTarget, use func(admission.RepositoryPoolHandoff) error) error {
	f.calls++
	return use(admission.RepositoryPoolHandoff{Target: target})
}

func TestRepositoryPoolFenceSeamInstallsOnlyForRegisteredAdapter(t *testing.T) {
	fence, e := repositoryPoolFenceFor(nil)
	if e != nil || fence != nil {
		t.Fatal("nil config changed the fence", e)
	}
	fence, e = repositoryPoolFenceFor(&adminConfiguration{})
	if e != nil || fence != nil {
		t.Fatal("missing garm management changed the fence", e)
	}
	qualified := &repositoryPoolFenceConfiguration{Interface: "fixture_fence_v1", Establishes: map[string]string{"exclusive_authorized_change_boundary": strings.Repeat("e", 64)}}
	withFence := func(mutate func(*adminConfiguration, *garmManagementConfiguration)) *adminConfiguration {
		establishes := map[string]string{}
		for requirement, digest := range qualified.Establishes {
			establishes[requirement] = digest
		}
		a := &adminConfiguration{GarmManagement: &garmManagementConfiguration{RepositoryPoolFence: &repositoryPoolFenceConfiguration{Interface: qualified.Interface, Establishes: establishes}, StockRepository: &stockRepositoryConfig{}}}
		if mutate != nil {
			mutate(a, a.GarmManagement)
		}
		return a
	}
	// Without the stock repository onboarding runtime there is no promotion
	// route to qualify.
	if _, e = repositoryPoolFenceFor(withFence(func(a *adminConfiguration, m *garmManagementConfiguration) { m.StockRepository = nil })); e == nil {
		t.Fatal("fence without stock repository onboarding accepted")
	}
	// Junk adapter identity or evidence is refused before any installation.
	if _, e = repositoryPoolFenceFor(withFence(func(_ *adminConfiguration, m *garmManagementConfiguration) {
		m.RepositoryPoolFence.Interface = "Bad Name"
	})); e == nil {
		t.Fatal("malformed adapter interface accepted")
	}
	if _, e = repositoryPoolFenceFor(withFence(func(_ *adminConfiguration, m *garmManagementConfiguration) {
		m.RepositoryPoolFence.Establishes = map[string]string{"exclusive_authorized_change_boundary": "not-a-digest"}
	})); e == nil {
		t.Fatal("malformed evidence digest accepted")
	}
	// Production registers no factory: even a well-formed configuration is
	// refused instead of being silently ignored.
	if _, e = repositoryPoolFenceFor(withFence(nil)); e == nil {
		t.Fatal("unregistered adapter installed a fence")
	}
	// A registered factory (test-only stand-in for a future qualified
	// adapter) is the only path that installs a fence.
	built := &fixtureFence{}
	repositoryPoolFenceFactories[qualified.Interface] = func(cfg repositoryPoolFenceConfiguration) (admission.RepositoryPoolFence, error) {
		if cfg.Interface != qualified.Interface || cfg.Establishes["exclusive_authorized_change_boundary"] != strings.Repeat("e", 64) {
			t.Error("factory received different configuration")
		}
		return built, nil
	}
	t.Cleanup(func() { delete(repositoryPoolFenceFactories, qualified.Interface) })
	fence, e = repositoryPoolFenceFor(withFence(nil))
	if e != nil || fence != admission.RepositoryPoolFence(built) {
		t.Fatal("registered adapter did not install the fence", e)
	}
}

// Without a qualified adapter the admin server installs no fence and the
// staged-pool promotion path keeps returning its honest 409; with a
// test-registered adapter the same seam installs the fence and promotion
// reaches the membership layer, which still fails closed on the unqualified
// handoff.
func TestRepositoryPoolFenceSeamPreservesDisabledPromotionByDefault(t *testing.T) {
	keys := credentials(t)
	dir := t.TempDir()
	write := func(name, value string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	readToken := write("read.token", strings.Repeat("a", 64))
	writeToken := write("write.token", strings.Repeat("b", 64))
	budget := admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}
	store, err := admission.OpenSQLite(filepath.Join(dir, "ledger.db"), admission.Config{Global: budget, Hosts: map[string]admission.Host{"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}}, Pools: map[string]admission.Pool{"pool-a": {Budget: budget, Hosts: []string{"host-a"}}}, MaxObservationAge: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{Host: "host-a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}}}); err != nil {
		t.Fatal(err)
	}
	if err = store.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{Repositories: []admission.BrokerRepositoryPolicy{}, Groups: []admission.ServerGroup{{ID: fenceFixtureGroup, Name: "build", Hosts: []string{"host-a"}, Pools: []string{}, Repositories: []string{}, Limit: budget}}}); err != nil {
		t.Fatal(err)
	}
	newServer := func(mutate func(*adminConfiguration)) (*http.Server, func(), error) {
		config := &adminConfiguration{
			Listen: "127.0.0.1:8444", TokenFile: readToken, TLS: keys.serverFiles,
			ManagementTokenFile:              writeToken,
			EnableExperimentalManagement:     true,
			EnableExperimentalGarmManagement: true,
			GarmManagement:                   &garmManagementConfiguration{},
			garmRuntime:                      fenceTestGarmRuntime{},
		}
		if mutate != nil {
			mutate(config)
		}
		return newAdminServerWithSources(config, store, true, adminStartupSources{})
	}
	post := func(srv *http.Server, action, extra string) *httptest.ResponseRecorder {
		rev := strings.Repeat("a", 64)
		r := httptest.NewRequest(http.MethodPost, "https://127.0.0.1/admin/api/v1/repository-enrollment", strings.NewReader(`{"action":"`+action+`","github_id":"42","revision":"`+rev+`"`+extra+`}`))
		r.Header.Set("Authorization", "Bearer "+strings.Repeat("b", 64))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, r)
		return w
	}
	// Default: no fence configuration, no registered adapter. Inspection
	// works and reports the missing adapter; promotion refuses with the exact
	// honest 409 the branch has always returned.
	server, closeServer, err := newServer(nil)
	if err != nil {
		t.Fatal(err)
	}
	if w := post(server, "inspect_stage", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"promotion_adapter_available":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := post(server, "promote", `,"promotion_revision":"`+strings.Repeat("a", 64)+`"`); w.Code != 409 || !strings.Contains(w.Body.String(), "shared admission is not qualified; the pool remains disabled") {
		t.Fatal("default promotion behavior changed", w.Code, w.Body.String())
	}
	closeServer()
	// A fence configuration without a registered qualified adapter fails the
	// server closed at startup; it is never silently ignored.
	qualified := &repositoryPoolFenceConfiguration{Interface: "fixture_fence_v1", Establishes: map[string]string{"exclusive_authorized_change_boundary": strings.Repeat("e", 64)}}
	addFence := func(c *adminConfiguration) {
		c.GarmManagement.RepositoryPoolFence = qualified
		c.GarmManagement.StockRepository = &stockRepositoryConfig{}
	}
	if _, _, err = newServer(addFence); err == nil {
		t.Fatal("unregistered fence adapter passed startup")
	}
	// With a test-registered adapter the single seam installs the fence:
	// inspection reports the adapter and promotion now reaches the membership
	// check, which still fails closed on the unqualified fixture handoff.
	built := &fixtureFence{}
	repositoryPoolFenceFactories[qualified.Interface] = func(repositoryPoolFenceConfiguration) (admission.RepositoryPoolFence, error) { return built, nil }
	t.Cleanup(func() { delete(repositoryPoolFenceFactories, qualified.Interface) })
	server, closeServer, err = newServer(addFence)
	if err != nil {
		t.Fatal(err)
	}
	defer closeServer()
	if w := post(server, "inspect_stage", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"promotion_adapter_available":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := post(server, "promote", `,"promotion_revision":"`+strings.Repeat("a", 64)+`"`); w.Code != 409 || !strings.Contains(w.Body.String(), "membership was not confirmed") {
		t.Fatal("installed fence did not reach the membership check", w.Code, w.Body.String())
	}
	if built.calls == 0 {
		t.Fatal("installed fence was never consulted")
	}
}
