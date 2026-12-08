package admission

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// This proves persisted ledger accounting with disposable profile identities.
// It neither dispatches a runner nor proves any real retirement or GitHub job.
func TestNamedGroupHeldReservationBlocksSecondRepoAfterReopen(t *testing.T) {
	const secondPool = "33333333-3333-4333-8333-333333333333"
	const secondRepo = "44444444-4444-4444-8444-444444444444"
	const group = "55555555-5555-4555-8555-555555555555"
	const token = "offline-fixture"
	ctx := t.Context()
	poolSpec := nativeapi.Pool{Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("a", 64), Type: "container",
		Arch: "amd64", ExpectedProfiles: []string{"runner"}, StoragePool: "storage", Bridge: "bridge"}
	policy, err := nativeapi.NewPolicy(nativeapi.PolicySpec{Version: nativeapi.PolicyVersion, Controller: "controller", Host: "a",
		DomainID: strings.Repeat("a", 64), NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64),
		ServerVersion: nativeapi.NativeVersion, Pools: map[string]nativeapi.Pool{profilePool: poolSpec, secondPool: poolSpec}})
	if err != nil {
		t.Fatal(err)
	}
	f := nativeExecutionFixture(t, policy.Digest())
	store := f.store
	config := sqliteSnapshot(t, store).Config
	budget := Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	config.Global = budget
	host := config.Hosts["a"]
	host.Budget = budget
	config.Hosts["a"] = host
	repositories := map[string]string{profilePool: profileRepo, secondPool: secondRepo}
	for pool := range repositories {
		config.Pools[pool] = Pool{Budget: budget, Hosts: []string{"a"}}
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	// Seed only fixture config; real profile and admission transactions run below.
	if _, err = store.db.ExecContext(ctx, "UPDATE metadata SET config=? WHERE id=1", raw); err != nil {
		t.Fatal(err)
	}
	if err = store.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pool := strings.TrimPrefix(r.URL.Path, "/api/v1/pools/")
		repo, ok := repositories[pool]
		if !ok || r.URL.Path != "/api/v1/pools/"+pool || r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "offline fixture request refused", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": pool, "repo_id": repo, "provider_name": "capacity",
			"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64", "max_runners": 4})
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	execution := placementRequest("fixture").Execution
	execution.Name = ""
	res := Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
	var repoPolicies []BrokerRepositoryPolicy
	for _, pool := range []string{profilePool, secondPool} {
		o, err := stockidentity.Observe(ctx, stockidentity.Configuration{Endpoint: server.URL, Token: token,
			Provider: "capacity", Pool: pool, TLS: &tls.Config{RootCAs: roots}})
		if err != nil {
			t.Fatal(err)
		}
		in := BrokerPoolProfileRequest{SourceIdentity: o.SourceIdentity(), SizeProfile: "small", ExpectedResources: res,
			Authority: StockProviderAuthority{Controller: "controller", PoolID: pool, ProviderName: "capacity", ClientFingerprint: strings.Repeat("f", 64)},
			Execution: execution}
		if _, err := store.RegisterBrokerPoolProfile(ctx, in, o, map[int64]nativeapi.Policy{f.binding.Sequence: policy}); err != nil {
			t.Fatal(err)
		}
		repoPolicies = append(repoPolicies, BrokerRepositoryPolicy{ID: repositories[pool], Weight: 1, MaxRunners: 4,
			Pools: []BrokerPoolPolicy{{ID: pool, MaxRunners: 4}}})
	}
	desired := BrokerPolicy{Repositories: repoPolicies, Groups: []ServerGroup{{ID: group, Name: "Offline shared",
		Hosts: []string{"a"}, Repositories: []string{profileRepo, secondRepo}, Pools: []string{},
		Limit: Resources{CPU: budget.CPU, RAM: budget.RAM, Runners: 1}}}}
	if err := store.ReplaceBrokerPolicy(ctx, desired); err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, store, nil)
	a := Request{Key: "shared-fixture-a", Pool: profilePool, Host: "a", Resources: res}
	b := Request{Key: "shared-fixture-b", Pool: secondPool, Host: "a", Resources: res}
	if got, err := store.Admit(ctx, a); err != nil || got.Replay {
		t.Fatalf("original fixture charge: %+v %v", got, err)
	}
	reconcileSQLite(t, store, []InventoryResource{{ID: "original-a", Host: a.Host, Pool: a.Pool,
		ReservationKey: a.Key, Resources: a.Resources, State: "unknown"}})
	if r, err := store.MarkDeleting(ctx, a); err != nil || r.State != "deleting" {
		t.Fatalf("original not marked held/deleting: %+v %v", r, err)
	}
	path := store.path
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenSQLite(filepath.Clean(path), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// A complete snapshot without the old name is deliberately not release proof.
	reconcileSQLite(t, store, nil)
	if _, err = store.Admit(ctx, b); !errors.Is(err, ErrDenied) {
		t.Fatalf("second repository was not denied by shared cap: %v", err)
	}
	got := sqliteSnapshot(t, store)
	if !got.Ready || got.Allocated.Global != res || got.Allocated.Hosts["a"] != res || got.Allocated.Pools[a.Pool] != res ||
		got.Allocated.Pools[b.Pool] != (Resources{}) || len(got.Reservations) != 1 || got.Reservations[a.Key].State != "deleting" {
		t.Fatalf("unexpected retained shared accounting: %+v", got.Allocated)
	}
	if _, err = store.LookupRelease(ctx, a.Key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unexpected release evidence after reopen: %v", err)
	}
	// Positive control: the same B request succeeds by raising only the group
	// runner cap, without removing A's charge or fabricating a release witness.
	current, err := store.BrokerPolicy(ctx)
	if err != nil || len(current.Groups) != 1 {
		t.Fatalf("persisted shared group unavailable: %v", err)
	}
	current.Groups[0].Limit.Runners = 2
	if err = store.ReplaceBrokerPolicy(ctx, current); err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, store, nil)
	if got, err := store.Admit(ctx, b); err != nil || got.Replay {
		t.Fatalf("higher group cap did not admit identical B: %+v %v", got, err)
	}
	got = sqliteSnapshot(t, store)
	if got.Allocated.Pools[a.Pool] != res || got.Allocated.Pools[b.Pool] != res || got.Allocated.Global.Runners != 2 ||
		got.Reservations[a.Key].State != "deleting" {
		t.Fatal("control changed original charge rather than only available group headroom")
	}
}
