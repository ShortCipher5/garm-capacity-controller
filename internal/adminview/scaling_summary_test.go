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

type stubScalingGarmManager struct {
	snap GarmOverview
}

func (s *stubScalingGarmManager) Snapshot(context.Context) (GarmOverview, error) { return s.snap, nil }
func (s *stubScalingGarmManager) UpdatePool(context.Context, string, string, string, garmapi.PoolUpdate, string) (garmapi.ManagedPool, error) {
	return garmapi.ManagedPool{}, ErrConfiguration
}
func (s *stubScalingGarmManager) UpdateRepositoryBalancer(context.Context, string, string, string, string, string) (garmapi.ManagedRepository, error) {
	return garmapi.ManagedRepository{}, ErrConfiguration
}
func (s *stubScalingGarmManager) ResolvePool(context.Context, string) (garmapi.ManagedPool, error) {
	return garmapi.ManagedPool{}, ErrConfiguration
}

func TestProfileRetireAndScalingSummaryDesiredVsUpstreamAndOverLimit(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	const repoID = "11111111-2222-4333-8444-555555555555"
	const poolID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

	store, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), admission.Config{
		Global: admission.Resources{CPU: 8000, RAM: 16384, Runners: 4},
		Hosts: map[string]admission.Host{
			"srv-1": {Budget: admission.Resources{CPU: 4000, RAM: 8192, Runners: 1}, Mode: "enabled", Healthy: true, ObservedAt: now},
		},
		Pools:             map[string]admission.Pool{poolID: {Budget: admission.Resources{CPU: 4000, RAM: 8192, Runners: 2}, Hosts: []string{"srv-1"}}},
		MaxObservationAge: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer store.Close()

	if err := store.ProfileUpsert(ctx, "linux-small", 2000, 4096, 10240); err != nil {
		t.Fatalf("ProfileUpsert: %v", err)
	}
	// Reconcile 2 live observed runners on poolID / srv-1, while host budget is 1 and controller pool cap is 1 (over-limit!).
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatalf("BeginReconciliation: %v", err)
	}
	if err := store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{
		Hosts: []admission.HostObservation{{
			Host: "srv-1", ObservedAt: time.Now().UTC(), Healthy: true,
			GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true,
		}},
		Resources: []admission.InventoryResource{
			{Host: "srv-1", ID: "vm-1", Pool: poolID, Resources: admission.Resources{CPU: 2000, RAM: 4096, Disk: 10240, Runners: 1}, State: "running"},
			{Host: "srv-1", ID: "vm-2", Pool: poolID, Resources: admission.Resources{CPU: 2000, RAM: 4096, Disk: 10240, Runners: 1}, State: "running"},
		},
	}); err != nil {
		t.Fatalf("CompleteReconciliation: %v", err)
	}
	if err := store.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Revision: 0,
		Repositories: []admission.BrokerRepositoryPolicy{{
			ID: repoID, Weight: 3, MaxRunners: 1,
			Pools: []admission.BrokerPoolPolicy{{ID: poolID, MaxRunners: 1, WarmIdle: 0}},
		}},
		Groups: []admission.ServerGroup{},
	}); err != nil {
		t.Fatalf("ReplaceBrokerPolicy: %v", err)
	}

	readTok := strings.Repeat("1", 64)
	writeTok := strings.Repeat("2", 64)
	h, err := New(store, readTok, nil, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := h.EnableManagement(writeTok); err != nil {
		t.Fatalf("EnableManagement: %v", err)
	}
	if err := h.SetGarmManager(&stubScalingGarmManager{
		snap: GarmOverview{
			SettingsAvailable: true,
			Settings: garmapi.ManagementSnapshot{
				Repositories: []garmapi.ManagedRepository{{ID: repoID, Owner: "acme", Name: "app", Balancer: "pack"}},
				Pools:        []garmapi.ManagedPool{{ID: poolID, RepositoryID: repoID, Enabled: true, MaxRunners: 5, MinIdleRunners: 1, Priority: 100}},
			},
		},
	}, false); err != nil {
		t.Fatalf("SetGarmManager: %v", err)
	}

	// 1. Retire profile via POST /admin/api/v1/profiles/linux-small/retire.
	retireReq := httptest.NewRequest(http.MethodPost, "https://127.0.0.1/admin/api/v1/profiles/linux-small/retire", strings.NewReader(`{"reason":"replaced by linux-v2"}`))
	retireReq.Header.Set("Authorization", "Bearer "+writeTok)
	retireReq.Header.Set("Content-Type", "application/json")
	retireRec := httptest.NewRecorder()
	h.ServeHTTP(retireRec, retireReq)
	if retireRec.Code != http.StatusOK || !strings.Contains(retireRec.Body.String(), `"retired":true`) {
		t.Fatalf("POST retire status=%d body=%s", retireRec.Code, retireRec.Body.String())
	}

	// 2. GET /admin/api/v1/scaling-summary shows Desired Controller Policy vs Effective Upstream GARM + OverLimit flags + retired profile.
	sumReq := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/scaling-summary", nil)
	sumReq.Header.Set("Authorization", "Bearer "+readTok)
	sumRec := httptest.NewRecorder()
	h.ServeHTTP(sumRec, sumReq)
	if sumRec.Code != http.StatusOK {
		t.Fatalf("GET scaling-summary status=%d body=%s", sumRec.Code, sumRec.Body.String())
	}
	var view ScalingSummaryView
	if err := json.Unmarshal(sumRec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode scaling summary: %v", err)
	}
	if !view.UpstreamGarmAvailable || len(view.Hosts) != 1 || !view.Hosts[0].OverLimitNewPlacementsPaused {
		t.Fatalf("expected srv-1 over_limit_new_placements_stopped=true, got %+v", view.Hosts)
	}
	if len(view.Repositories) != 1 || !view.Repositories[0].OverLimitNewPlacementsPaused || view.Repositories[0].ControllerWeight != 3 {
		t.Fatalf("expected repo over-limit with weight 3, got %+v", view.Repositories)
	}
	if view.Repositories[0].ChargeAttribution != "incomplete" || view.UnattributedRunners != 0 {
		t.Fatalf("policy-only association presented as verified: %+v", view.Repositories[0])
	}
	p := view.Repositories[0].Pools[0]
	if !p.OverLimitNewPlacementsPaused || p.ControllerMaxRunners != 1 || p.UpstreamGarm == nil || p.UpstreamGarm.MaxRunners != 5 || !p.UpstreamDiffersFromPolicy {
		t.Fatalf("expected pool desired(1) vs upstream(5) divergence and over-limit flag, got %+v", p)
	}
	if len(view.Profiles) != 1 || !view.Profiles[0].Retired || view.Profiles[0].RetiredReason != "replaced by linux-v2" {
		t.Fatalf("expected retired profile in scaling summary, got %+v", view.Profiles)
	}
}

func TestScalingSummaryWithholdsConflictingUpstreamPool(t *testing.T) {
	const repoID = "11111111-2222-4333-8444-555555555555"
	const otherRepoID = "22222222-2222-4333-8444-555555555555"
	const poolID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	budget := admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}
	store, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), admission.Config{
		Global:            budget,
		Hosts:             map[string]admission.Host{"host": {Budget: budget, Mode: "enabled", ObservedAt: time.Now().UTC()}},
		Pools:             map[string]admission.Pool{poolID: {Budget: budget, Hosts: []string{"host"}}},
		MaxObservationAge: 5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.ReplaceBrokerPolicy(t.Context(), admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{{ID: repoID, Weight: 1, MaxRunners: 4,
			Pools: []admission.BrokerPoolPolicy{{ID: poolID, MaxRunners: 4}}}},
		Groups: []admission.ServerGroup{},
	}); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("1", 64)
	h, err := New(store, token, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	manager := &stubScalingGarmManager{snap: GarmOverview{SettingsAvailable: true,
		Settings: garmapi.ManagementSnapshot{Pools: []garmapi.ManagedPool{{
			ID: poolID, RepositoryID: otherRepoID, MaxRunners: 19, Enabled: true,
		}}},
	}}
	if err := h.SetGarmManager(manager, false); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/scaling-summary", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	result := httptest.NewRecorder()
	h.ServeHTTP(result, req)
	var view ScalingSummaryView
	if result.Code != http.StatusOK || json.Unmarshal(result.Body.Bytes(), &view) != nil ||
		len(view.Repositories) != 1 || len(view.Repositories[0].Pools) != 1 {
		t.Fatalf("scaling summary status=%d body=%s", result.Code, result.Body)
	}
	pool := view.Repositories[0].Pools[0]
	if pool.UpstreamState != "ownership_conflict" || pool.UpstreamGarm != nil || pool.UpstreamDiffersFromPolicy ||
		pool.PlacementHold != "upstream_pool_ownership_conflict" {
		t.Fatalf("conflicting pool settings looked authoritative: %+v", pool)
	}
}

func TestScalingSummaryShowsSharedCapHeldByOriginalRepo(t *testing.T) {
	const (
		repoA = "11111111-2222-4333-8444-555555555555"
		repoB = "22222222-2222-4333-8444-555555555555"
		poolA = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
		poolB = "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee"
		group = "cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	)
	budget := admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}
	store, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), admission.Config{
		Global: budget,
		Hosts:  map[string]admission.Host{"host": {Budget: budget, Mode: "enabled", ObservedAt: time.Now().UTC()}},
		Pools: map[string]admission.Pool{
			poolA: {Budget: budget, Hosts: []string{"host"}},
			poolB: {Budget: budget, Hosts: []string{"host"}},
		},
		MaxObservationAge: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	ctx := t.Context()
	reconcile := func(resources []admission.InventoryResource) {
		t.Helper()
		fence, err := store.BeginReconciliation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{
			Hosts: []admission.HostObservation{{Host: "host", ObservedAt: time.Now().UTC(), Healthy: true,
				GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}},
			Resources: resources,
		}); err != nil {
			t.Fatal(err)
		}
	}
	reconcile(nil)
	if err := store.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{
			{ID: repoA, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: poolA, MaxRunners: 2}}},
			{ID: repoB, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: poolB, MaxRunners: 2}}},
		},
		Groups: []admission.ServerGroup{{ID: group, Name: "Shared Linux", Hosts: []string{"host"},
			Repositories: []string{repoA, repoB}, Pools: []string{},
			Limit: admission.Resources{CPU: 2000, RAM: 4096, Runners: 1}}},
	}); err != nil {
		t.Fatal(err)
	}
	reconcile([]admission.InventoryResource{
		{Host: "host", ID: "original", Pool: poolA, Resources: admission.Resources{CPU: 1000, RAM: 1024, Runners: 1}, State: "unknown"},
	})
	token := strings.Repeat("1", 64)
	h, err := New(store, token, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/scaling-summary", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	result := httptest.NewRecorder()
	h.ServeHTTP(result, req)
	var view ScalingSummaryView
	if result.Code != http.StatusOK || json.Unmarshal(result.Body.Bytes(), &view) != nil ||
		len(view.Repositories) != 2 || len(view.Groups) != 1 {
		t.Fatalf("scaling summary status=%d body=%s", result.Code, result.Body)
	}
	if b := view.Repositories[1]; b.RepositoryID != repoB || b.LiveAllocatedRunners != 0 {
		t.Fatalf("repo B inherited another repo's charge: %+v", b)
	}
	g := view.Groups[0]
	if g.ID != group || g.Name != "Shared Linux" || len(g.Pools) != 2 || g.Pools[1] != poolB ||
		g.Charged.Runners != 1 || g.Limit.Runners != 1 || g.PlacementHold != "ledger_budget_reached" ||
		g.ChargeDetails == nil || g.ChargeDetails.UnknownRunners != 1 || g.ChargeDetails.UnusedGrantRunners != 0 {
		t.Fatalf("shared group lost the original charge or misattributed its state: %+v", g)
	}
}

func TestScalingRepositoryChargesIncludesHistoricalSiblingsAndWithholdsAmbiguousOwners(t *testing.T) {
	state := admission.BrokerGrantState{
		Policy: admission.BrokerPolicy{Repositories: []admission.BrokerRepositoryPolicy{
			{ID: "repo", Pools: []admission.BrokerPoolPolicy{{ID: "active"}, {ID: "policy-only"}}},
		}},
		PoolProfiles: map[string]admission.BrokerPoolProfile{
			"active":      {Repository: "repo", SourceIdentity: "source"},
			"old-sibling": {Repository: "repo", SourceIdentity: "source"},
			"changed":     {Repository: "repo", SourceIdentity: "source"},
		},
		PoolOwnerConflicts: map[string]bool{"changed": true},
		Allocated: admission.Allocations{Pools: map[string]admission.Resources{
			"active": {Runners: 2}, "old-sibling": {Runners: 3}, "policy-only": {Runners: 1}, "changed": {Runners: 4}, "unknown": {Runners: 1},
		}},
	}
	totals, incomplete, unassigned := scalingRepositoryCharges(state)
	if totals["repo"] != 6 || !incomplete["repo"] || unassigned != 5 {
		t.Fatalf("wrong repository accounting: charges=%v incomplete=%v unassigned=%d", totals, incomplete, unassigned)
	}
	state.PoolProfiles["old-sibling"] = admission.BrokerPoolProfile{Repository: "repo", SourceIdentity: "other-source"}
	totals, incomplete, unassigned = scalingRepositoryCharges(state)
	if totals["repo"] != 1 || !incomplete["repo"] || unassigned != 10 {
		t.Fatalf("combined incompatible scopes: charges=%v incomplete=%v unassigned=%d", totals, incomplete, unassigned)
	}
}

func TestScalingSummaryIncludesPendingPreparationsWithoutReassigningHistory(t *testing.T) {
	state := admission.BrokerGrantState{
		Policy:            admission.BrokerPolicy{Repositories: []admission.BrokerRepositoryPolicy{{ID: "repo", Pools: []admission.BrokerPoolPolicy{{ID: "pending"}}}}},
		PoolProfiles:      map[string]admission.BrokerPoolProfile{"prior": {Repository: "repo", SourceIdentity: "source"}},
		PendingBirthPools: map[string]admission.PendingBirthPool{"pending": {Repository: "repo", SourceIdentity: "source"}},
		Allocated:         admission.Allocations{Pools: map[string]admission.Resources{"pending": {Runners: 1}, "prior": {Runners: 1}}},
	}
	totals, incomplete, unassigned := scalingRepositoryCharges(state)
	if totals["repo"] != 2 || incomplete["repo"] || unassigned != 0 {
		t.Fatalf("pending original omitted: %v %v %v", totals, incomplete, unassigned)
	}
	state.PendingBirthPools["pending"] = admission.PendingBirthPool{Repository: "repo", SourceIdentity: "other"}
	totals, _, unassigned = scalingRepositoryCharges(state)
	if totals["repo"] != 0 || unassigned != 2 {
		t.Fatalf("merged unrelated authorities: %v %v", totals, unassigned)
	}
}
