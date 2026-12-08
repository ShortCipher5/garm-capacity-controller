package brokerinput

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

const managedOfflineCapController = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

func managedOfflineCapAuthority(pool string) admission.StockProviderAuthority {
	authority := scAuthority(pool)
	authority.Controller = managedOfflineCapController
	return authority
}

func managedOfflineCapExecution() admission.ExecutionImage {
	execution := scExecution()
	execution.Controller = managedOfflineCapController
	return execution
}

// Uses real mutual TLS and the concrete managed read client over test-only
// protocol fixtures. Neither the managed supervisor nor Incus is installed,
// and nothing here qualifies a production source or issuance decision.
func TestOfflineCapReadsThroughManagedMTLS(t *testing.T) {
	ctx := t.Context()
	pools := []scPool{{scPoolA, scRepoA, false}, {scPoolB, scRepoB, false}}
	rows := make([]map[string]any, 0, len(pools))
	for _, p := range pools {
		rows = append(rows, map[string]any{
			"id": p.id, "repo_id": p.repo, "provider_name": "capacity", "generation": 1,
			"max_runners": 4, "enabled": true, "tags": []map[string]string{{"name": p.id}},
			"flavor": "small", "image": "image", "os_arch": "amd64", "os_type": "linux",
		})
	}

	var allowedLeaf atomic.Pointer[[32]byte]
	var allowedReads, deniedRole atomic.Int64
	stock, trust, wrongRole := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			t.Error("managed request without authenticated client leaf")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if allowed := allowedLeaf.Load(); allowed == nil || sha256.Sum256(r.TLS.PeerCertificates[0].Raw) != *allowed {
			deniedRole.Add(1)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.URL.RawQuery != "" {
			t.Error("managed read crossed method or credential boundary")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var payload any
		switch r.URL.Path {
		case "/api/v1/pools":
			payload = rows
		case "/api/v1/pools/" + scPoolA:
			payload = rows[0]
		case "/api/v1/pools/" + scPoolB:
			payload = rows[1]
		case "/api/v1/jobs":
			payload = []map[string]any{{
				"workflow_job_id": 1, "repo_id": scRepoB, "status": "queued",
				"labels": []string{scPoolB}, "created_at": time.Now().UTC().Add(-time.Minute),
			}}
		case "/api/v1/instances":
			payload = []map[string]any{}
		default:
			t.Errorf("unexpected managed source path %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		allowedReads.Add(1)
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("1", 64))
		w.Header().Set(managedsource.ControllerHeader, managedOfflineCapController)
		if err := json.NewEncoder(w).Encode(payload); err != nil {
			t.Error(err)
		}
	}))
	controllerLeaf := sha256.Sum256(trust.Certificates[0].Certificate[0])
	allowedLeaf.Store(&controllerLeaf)
	serverPin := sha256.Sum256(stock.Certificate().RawSubjectPublicKeyInfo)
	pin := hex.EncodeToString(serverPin[:])
	store := managedOfflineCapLedger(t, stock, trust, pin, pools)
	policy, err := store.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const group = "33333333-3333-4333-8333-333333333333"
	policy.Groups = []admission.ServerGroup{{
		ID: group, Name: "Shared CI", Hosts: []string{"host"},
		Repositories: []string{scRepoA, scRepoB}, Pools: []string{},
		Limit: admission.Resources{CPU: 4000, RAM: 4000, Runners: 1},
	}}
	if err := store.ReplaceBrokerPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	candidate := sharedGrantBatch(t, store, "managed-offline-cap-original-a", scPoolA)
	for i := range candidate.Grants {
		candidate.Grants[i].Authority = managedOfflineCapAuthority(scPoolA)
		candidate.Grants[i].Execution = managedOfflineCapExecution()
	}
	if _, err := store.IssueBrokerGrants(ctx, candidate); err != nil {
		t.Fatal(err)
	}
	a := sharedPlacement(scPoolA, "managed-original-a")
	a.Execution.Controller = managedOfflineCapController
	requestKey := sha256.Sum256([]byte(a.Execution.Controller + "\x00" + a.Pool + "\x00" + a.Execution.Name))
	a.Key = hex.EncodeToString(requestKey[:])
	if _, err := store.AdmitStockProviderPlacement(ctx, a, managedOfflineCapAuthority(scPoolA), strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	before, err := store.ReadBrokerGrantState(ctx)
	if err != nil || before.Allocated.Global.Runners != 1 || len(before.Reservations) != 1 ||
		before.Reservations[a.Key].Request.Resources.Runners != 1 {
		t.Fatalf("fixture did not establish A's exact held charge: %v", err)
	}
	fingerprint := before.PoolProfiles[scPoolB].SourceIdentity
	if fingerprint == "" || fingerprint != before.PoolProfiles[scPoolA].SourceIdentity {
		t.Fatal("both pool profiles must be enrolled against the same managed source")
	}

	const repoID = 12345
	const path = "/repos/owner/repo/actions/runs/9/attempts/2"
	var githubReads atomic.Int64
	githubServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		githubReads.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer managed-fixture-job-token" {
			t.Error("unexpected GitHub method or credential")
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case path:
			fmt.Fprint(w, "{\"id\":9,\"workflow_id\":8,\"run_attempt\":2,\"repository\":{\"id\":12345,\"full_name\":\"owner/repo\"},\"name\":\"Build\",\"status\":\"queued\",\"conclusion\":null}")
		case path + "/jobs":
			fmt.Fprintf(w, "{\"total_count\":1,\"jobs\":[{\"id\":1,\"run_id\":9,\"run_attempt\":2,\"status\":\"queued\",\"runner_id\":null,\"runner_name\":\"\",\"conclusion\":null,\"started_at\":null,\"completed_at\":null,\"labels\":[%q]}]}", scPoolB)
		default:
			t.Errorf("unexpected GitHub repository path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(githubServer.Close)
	roots := x509.NewCertPool()
	roots.AddCert(githubServer.Certificate())
	repository := demandrepair.Repository{GarmID: scRepoB, Host: "github.example", Owner: "owner", Name: "repo"}
	client, err := demandrepair.NewCIHealthGitHub(githubServer.URL, repository.Host, "managed-fixture",
		func(context.Context, string) (string, error) { return "managed-fixture-job-token", nil },
		&tls.Config{RootCAs: roots}, []demandrepair.Repository{repository})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	github, err := demandrepair.NewCIHealthSource(client, []demandrepair.CIRepository{{Repository: repository, GitHubID: repoID}})
	if err != nil {
		t.Fatal(err)
	}
	scope := offlineCapReadScope{GARMSource: fingerprint, GitHubSource: github.SourceID(), GARMRepository: scRepoB,
		HeldRequestKey: a.Key, RepositoryID: repoID, JobID: 1, RunID: 9, Attempt: 2}
	opt := capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 10}

	for _, tc := range []struct {
		name  string
		tls   *tls.Config
		repos []string
	}{
		{"scoped", trust, []string{scRepoA, scRepoB}},
		{"different authenticated role", wrongRole, []string{scRepoA, scRepoB}},
		{"missing client identity", &tls.Config{RootCAs: trust.RootCAs, MinVersion: tls.VersionTLS13}, []string{scRepoA, scRepoB}},
		{"wrong repository scope", trust, []string{scRepoA}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readsBefore := githubReads.Load()
			allowedBefore, deniedBefore := allowedReads.Load(), deniedRole.Load()
			garm, err := garmapi.NewManagedDemand(stock.URL, pin, managedOfflineCapController, tc.tls, []string{"capacity"}, tc.repos)
			if tc.name == "missing client identity" {
				if err == nil {
					garm.Close()
					t.Fatal("managed client constructor accepted a missing client identity")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				defer garm.Close()
				if garm.SourceIdentity() != "" {
					t.Fatal("managed client acquired provenance before any authenticated read")
				}
				got, err := observeOfflineCapReads(ctx, store, garm, github, scope, opt)
				if tc.name == "scoped" {
					if err != nil || garm.SourceIdentity() != fingerprint || got.DemandDigest == "" || got.GitHub.RepositoryID != repoID ||
						got.GitHub.JobID != 1 || got.Ledger.GroupID != group || got.Ledger.Limit != 1 ||
						got.Ledger.HeldRequestKey != a.Key || got.Ledger.CandidateDigest == "" || githubReads.Load() <= readsBefore {
						t.Fatalf("managed composition did not join exact source, job and held charge: %+v %v", got, err)
					}
				} else if !errors.Is(err, capacitybroker.ErrSnapshot) || got.DemandDigest != "" {
					t.Fatalf("unqualified read yielded evidence: %+v %v", got, err)
				}
			}
			if tc.name == "different authenticated role" && (deniedRole.Load() <= deniedBefore || allowedReads.Load() != allowedBefore) {
				t.Fatal("wrong same-CA leaf did not reach and stop at the managed role guard")
			}
			if tc.name != "scoped" && githubReads.Load() != readsBefore {
				t.Fatal("rejected managed read reached GitHub")
			}
			after, err := store.ReadBrokerGrantState(ctx)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("managed cap observation changed ledger, grants or audit sequence", err)
			}
		})
	}
}

func managedOfflineCapLedger(t *testing.T, stock *httptest.Server, trust *tls.Config, pin string, identities []scPool) *admission.SQLiteStore {
	t.Helper()
	ctx := t.Context()
	now := time.Now().UTC()
	controllerID := managedOfflineCapController
	domain := strings.Repeat("a", 64)
	var pools []string
	for _, p := range identities {
		pools = append(pools, p.id)
	}
	policyPools := map[string]nativeapi.Pool{}
	for _, pool := range pools {
		policyPools[pool] = nativeapi.Pool{Flavor: "small", Image: "image", Fingerprint: strings.Repeat("b", 64), Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"}, StoragePool: "storage", Bridge: "bridge"}
	}
	nativePolicy, err := nativeapi.NewPolicy(nativeapi.PolicySpec{Version: nativeapi.PolicyVersion, Controller: controllerID, Host: "host", DomainID: domain, NativeSHA256: strings.Repeat("c", 64), LauncherSHA256: strings.Repeat("d", 64), ServerVersion: nativeapi.NativeVersion, Pools: policyPools})
	if err != nil {
		t.Fatal(err)
	}
	var desc atomic.Pointer[nativeidentity.Descriptor]
	native, controllerTLS, ownerTLS := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != nativeidentity.Path {
			t.Error("unexpected native execution")
			w.WriteHeader(500)
			return
		}
		if d := desc.Load(); d != nil {
			json.NewEncoder(w).Encode(d)
			return
		}
		http.Error(w, "fixture not ready", http.StatusServiceUnavailable)
	}))
	defer native.Close()
	d := nativeidentity.Descriptor{DomainID: domain, PolicyDigest: nativePolicy.Digest(), OwnerServerLeaf: nativeidentity.Fingerprint(native.TLS.Certificates[0].Certificate[0]), OwnerClientLeaf: nativeidentity.Fingerprint(ownerTLS.Certificates[0].Certificate[0]), NativeServerKey: strings.Repeat("e", 64), NativeOrigin: nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)), NativeScope: nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")), NativeServerName: "private-native-domain", NativeServerVersion: "6.0.4"}
	desc.Store(&d)
	observeNative := func() nativeidentity.Observation {
		t.Helper()
		observed, err := nativeidentity.Observe(ctx, nativeidentity.Configuration{Endpoint: native.URL, TLS: controllerTLS, OwnerServerLeaf: d.OwnerServerLeaf, OwnerClientLeaf: d.OwnerClientLeaf, PolicyDigest: d.PolicyDigest, DomainID: domain})
		if err != nil {
			t.Fatal(err)
		}
		return observed
	}
	total := admission.Resources{CPU: 4000, RAM: 4000, Disk: 4000, Runners: 4}
	config := admission.Config{Global: total, MaxObservationAge: time.Minute,
		Hosts: map[string]admission.Host{"host": {Budget: total, Healthy: true, Mode: "enabled", ObservedAt: now}},
		Pools: map[string]admission.Pool{}}
	policy := admission.BrokerPolicy{Revision: 0}
	repoIndex := map[string]int{}
	for _, p := range identities {
		i, found := repoIndex[p.repo]
		if !found {
			i = len(policy.Repositories)
			repoIndex[p.repo] = i
			policy.Repositories = append(policy.Repositories, admission.BrokerRepositoryPolicy{ID: p.repo, Weight: 1, MaxRunners: 4})
		}
		policy.Repositories[i].Pools = append(policy.Repositories[i].Pools, admission.BrokerPoolPolicy{ID: p.id, MaxRunners: 4})
		config.Pools[p.id] = admission.Pool{Budget: total, Hosts: []string{"host"}}
	}
	path := filepath.Join(t.TempDir(), "ledger.db")
	store, err := admission.OpenSQLite(path, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if err = store.ProfileUpsert(ctx, "small", 1000, 1000, 1000); err != nil {
		t.Fatal(err)
	}
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	measured, err := admission.ObservedNativeHostBinding("host", observeNative())
	if err != nil {
		t.Fatal(err)
	}
	if err = store.BindHostIdentities(ctx, fence, []admission.HostBinding{measured}); err != nil {
		t.Fatal(err)
	}
	binding, err := store.LookupHostBinding(ctx, "host")
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := store.EnrollNativeDomain(ctx, admission.NativeDomainSpec{Controller: controllerID, Host: "host", HostBindingSequence: binding.Sequence, DomainID: domain, PolicyDigest: nativePolicy.Digest(), OwnerClientLeaf: d.OwnerClientLeaf, OwnerServerLeaf: d.OwnerServerLeaf}, observeNative())
	if err != nil {
		t.Fatal(err)
	}
	for _, pool := range pools {
		observed, err := stockidentity.Observe(ctx, stockidentity.Configuration{Endpoint: stock.URL, Provider: "capacity", Pool: pool, TLS: trust, ManagedServerKeyPin: pin, ManagedControllerID: controllerID})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{SourceIdentity: observed.SourceIdentity(), SizeProfile: "small", Authority: managedOfflineCapAuthority(pool), Execution: managedOfflineCapExecution()}, observed, map[int64]nativeapi.Policy{enrolled.Sequence: nativePolicy}); err != nil {
			t.Fatal(err)
		}
	}
	if err = store.ReplaceBrokerPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	if err = store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{Host: "host", ObservedAt: time.Now().UTC(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}}}); err != nil {
		t.Fatal(err)
	}
	return store
}
