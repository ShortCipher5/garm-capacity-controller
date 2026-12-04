//go:build linux

package brokerinput

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestGrantCycleWithSharedCapEvidenceIsStrictlyNonMutatingOnSlotReleaseRace(t *testing.T) {
	ctx := context.Background()
	const (
		controllerID = "11111111-1111-4111-8111-111111111111"
		poolA        = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		repoA        = "22222222-2222-4222-8222-222222222222"
		poolB        = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
		repoB        = "33333333-3333-4333-8333-333333333333"
		groupID      = "44444444-4444-4444-8444-444444444444"
	)

	domain := strings.Repeat("a", 64)
	execImage := admission.ExecutionImage{
		Controller: controllerID, Flavor: "small", Image: "image",
		Fingerprint: strings.Repeat("b", 64), Type: "container", Profiles: []string{"runner"}, Arch: "amd64",
	}
	poolDef := nativeapi.Pool{
		Flavor: execImage.Flavor, Image: execImage.Image, Fingerprint: execImage.Fingerprint,
		Type: execImage.Type, Arch: execImage.Arch, ExpectedProfiles: execImage.Profiles,
		StoragePool: "storage", Bridge: "bridge",
	}
	policy, err := nativeapi.NewPolicy(nativeapi.PolicySpec{
		Version: nativeapi.PolicyVersion, Controller: controllerID, Host: "host", DomainID: domain,
		NativeSHA256: strings.Repeat("c", 64), LauncherSHA256: strings.Repeat("d", 64), ServerVersion: nativeapi.NativeVersion,
		Pools: map[string]nativeapi.Pool{poolA: poolDef, poolB: poolDef},
	})
	if err != nil {
		t.Fatal(err)
	}
	var desc nativeidentity.Descriptor
	nativeSrv, controllerTLS, ownerTLS := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(desc)
	}))
	desc = nativeidentity.Descriptor{
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf:     nativeidentity.Fingerprint(nativeSrv.TLS.Certificates[0].Certificate[0]),
		OwnerClientLeaf:     nativeidentity.Fingerprint(ownerTLS.Certificates[0].Certificate[0]),
		NativeServerKey:     strings.Repeat("e", 64),
		NativeOrigin:        nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)),
		NativeScope:         nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")),
		NativeServerName:    "private-native-domain",
		NativeServerVersion: "6.0.4",
	}

	budget := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	cfg := admission.Config{
		Global: budget,
		Hosts:  map[string]admission.Host{"host": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{
			poolA: {Budget: budget, Hosts: []string{"host"}},
			poolB: {Budget: budget, Hosts: []string{"host"}},
		},
		MaxObservationAge: time.Hour,
	}
	dbPath := filepath.Join(t.TempDir(), "ledger.db")
	store, err := admission.OpenSQLite(dbPath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if err := store.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	nativeObs, err := nativeidentity.Observe(ctx, nativeidentity.Configuration{
		Endpoint: nativeSrv.URL, TLS: controllerTLS,
		OwnerServerLeaf: desc.OwnerServerLeaf, OwnerClientLeaf: desc.OwnerClientLeaf,
		PolicyDigest: desc.PolicyDigest, DomainID: domain,
	})
	if err != nil {
		t.Fatal(err)
	}
	measured, err := admission.ObservedNativeHostBinding("host", nativeObs)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BindHostIdentities(ctx, fence, []admission.HostBinding{measured}); err != nil {
		t.Fatal(err)
	}
	hostBinding, err := store.LookupHostBinding(ctx, "host")
	if err != nil {
		t.Fatal(err)
	}
	domainBinding, err := store.EnrollNativeDomain(ctx, admission.NativeDomainSpec{
		Controller: controllerID, Host: "host", HostBindingSequence: hostBinding.Sequence,
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerClientLeaf: desc.OwnerClientLeaf, OwnerServerLeaf: desc.OwnerServerLeaf,
	}, nativeObs)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{
		Host: "host", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true,
	}}}); err != nil {
		t.Fatal(err)
	}

	poolAJSON := map[string]any{
		"id": poolA, "repo_id": repoA, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 2, "min_idle_runners": 0, "tags": []map[string]string{{"name": "repo-a-fixed"}},
		"flavor": "small", "image": "image", "os_type": "linux", "os_arch": "amd64",
	}
	poolBJSON := map[string]any{
		"id": poolB, "repo_id": repoB, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 2, "min_idle_runners": 0, "tags": []map[string]string{{"name": "repo-b-fixed"}},
		"flavor": "small", "image": "image", "os_type": "linux", "os_arch": "amd64",
	}
	var mu sync.Mutex
	jobAQueued := true
	jobBQueued := false
	stockSrv, stockTrust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("1", 64))
		w.Header().Set(managedsource.ControllerHeader, controllerID)
		switch r.URL.Path {
		case "/api/v1/pools":
			json.NewEncoder(w).Encode([]any{poolAJSON, poolBJSON})
		case "/api/v1/pools/" + poolA:
			json.NewEncoder(w).Encode(poolAJSON)
		case "/api/v1/pools/" + poolB:
			json.NewEncoder(w).Encode(poolBJSON)
		case "/api/v1/jobs":
			var jobs []any
			if jobAQueued {
				jobs = append(jobs, map[string]any{
					"workflow_job_id": 101, "repo_id": repoA, "status": "queued",
					"labels": []string{"repo-a-fixed"}, "created_at": time.Now().Add(-2 * time.Minute),
					"locked_by": "00000000-0000-0000-0000-000000000000",
				})
			}
			if jobBQueued {
				jobs = append(jobs, map[string]any{
					"workflow_job_id": 202, "repo_id": repoB, "status": "queued",
					"labels": []string{"repo-b-fixed"}, "created_at": time.Now().Add(-time.Minute),
					"locked_by": "00000000-0000-0000-0000-000000000000",
				})
			}
			if jobs == nil {
				jobs = []any{}
			}
			json.NewEncoder(w).Encode(jobs)
		case "/api/v1/instances":
			json.NewEncoder(w).Encode([]any{})
		default:
			w.WriteHeader(404)
		}
	}))
	spki := sha256.Sum256(stockSrv.Certificate().RawSubjectPublicKeyInfo)
	pin := hex.EncodeToString(spki[:])

	authA := admission.StockProviderAuthority{Controller: controllerID, PoolID: poolA, ProviderName: "stock", ClientFingerprint: strings.Repeat("1", 64)}
	authB := admission.StockProviderAuthority{Controller: controllerID, PoolID: poolB, ProviderName: "stock", ClientFingerprint: strings.Repeat("2", 64)}
	for _, p := range []struct {
		id   string
		auth admission.StockProviderAuthority
	}{{poolA, authA}, {poolB, authB}} {
		obs, err := stockidentity.Observe(ctx, stockidentity.Configuration{
			Endpoint: stockSrv.URL, Provider: "stock", Pool: p.id, TLS: stockTrust,
			ManagedServerKeyPin: pin, ManagedControllerID: controllerID,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
			SourceIdentity: obs.SourceIdentity(), SizeProfile: "small", Authority: p.auth, Execution: execImage,
		}, obs, map[int64]nativeapi.Policy{domainBinding.Sequence: policy}); err != nil {
			t.Fatal(err)
		}
	}

	if err := store.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{
			{ID: repoA, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: poolA, MaxRunners: 2}}},
			{ID: repoB, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: poolB, MaxRunners: 2}}},
		},
		Groups: []admission.ServerGroup{{
			ID: groupID, Name: "shared-cap-one",
			Hosts: []string{"host"}, Repositories: []string{repoA, repoB}, Pools: []string{},
			Limit: admission.Resources{CPU: 2000, RAM: 2048, Runners: 1},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	demandClient, err := garmapi.NewManagedDemand(stockSrv.URL, pin, controllerID, stockTrust, []string{"stock"}, []string{repoA, repoB})
	if err != nil {
		t.Fatal(err)
	}
	defer demandClient.Close()
	opt := capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 10}

	// A plain reservation lacks stock grant provenance and is deliberately
	// refused by the planner while creating. Exercise the real offline grant,
	// placement and dispatch APIs to put A in the shared slot.
	first, err := GrantCycle(ctx, store, demandClient, opt, time.Minute)
	if err != nil || len(first.Grants) != 1 || first.Grants[0].Spec.Authority != authA {
		t.Fatalf("expected the initial Repo A stock grant, got %+v (err=%v)", first, err)
	}
	execA := execImage
	execA.Name = "runner-a"
	reqKeyA := nativeidentity.Fingerprint([]byte(controllerID + "\x00" + poolA + "\x00" + execA.Name))
	jobResources := admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
	digestA := nativeidentity.Fingerprint([]byte("repo-a-test-command"))
	planA, err := store.AdmitStockProviderPlacement(ctx, admission.PlacementRequest{
		Key: reqKeyA, Pool: poolA, Resources: jobResources, Execution: execA,
		Hosts: []string{"host"}, Strategy: "first_fit",
	}, authA, digestA)
	if err != nil {
		t.Fatal(err)
	}
	var permitA admission.DispatchPermit
	_, err = store.ExecuteStockProviderDispatch(ctx, planA, hostBinding, authA, digestA, func(_ context.Context, permit admission.DispatchPermit) (admission.DispatchReceipt, error) {
		permitA = permit
		return admission.DispatchReceipt{State: "confirmed", OperationID: "10000000-0000-4000-8000-000000000001", ResourceID: "runner-a"}, nil
	})
	if err != nil || permitA.ID() == "" {
		t.Fatalf("expected the actual Repo A dispatch permit: %v", err)
	}
	mu.Lock()
	jobAQueued = false
	jobBQueued = true
	mu.Unlock()

	// 1. Passing A's runner name or dispatch permit_id must NOT bind OccupyingRunnerBound;
	// only A's exact charged reservation request_key binds.
	for _, wrongKey := range []string{"runner-a", permitA.ID()} {
		res, err := GrantCycleWithSharedCapEvidence(ctx, store, demandClient, opt, time.Minute, wrongKey)
		if err != nil || len(res.Cycle.Grants) != 0 || len(res.SharedCapDenials) != 1 {
			t.Fatalf("wrongKey=%q: expected 0 grants and 1 denial observation, got %+v (err=%v)", wrongKey, res, err)
		}
		if res.SharedCapDenials[0].OccupyingRunnerBound {
			t.Fatalf("wrongKey=%q: non-request_key unexpectedly bound occupying runner", wrongKey)
		}
	}

	beforeState, err := store.ReadBrokerGrantState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(beforeState.Grants) != 1 || beforeState.Grants[0].ID != first.Grants[0].ID ||
		beforeState.Grants[0].State != "consumed" || beforeState.Grants[0].RequestKey != reqKeyA {
		t.Fatalf("expected only A's original consumed grant: %+v", beforeState.Grants)
	}
	// 2. Passing A's exact charged reservation request_key emits a strictly
	// read-only later observation without mutating audit or broker_grants.
	blocked, err := GrantCycleWithSharedCapEvidence(ctx, store, demandClient, opt, time.Minute, reqKeyA)
	if err != nil || len(blocked.Cycle.Grants) != 0 || len(blocked.SharedCapDenials) != 1 {
		t.Fatalf("expected 0 grants and 1 read-only denial observation, got %+v (err=%v)", blocked, err)
	}
	d := blocked.SharedCapDenials[0]
	if d.ObservationKind != admission.SharedGroupCapReadOnlyObservationKind || !d.ReadOnly || !d.MatchesDecisionSequence ||
		d.GroupID != groupID || d.GroupRunnerLimit != 1 || d.ChargedGroupRunners != 1 ||
		!d.OccupyingRunnerBound || d.OccupyingRunner.RequestKey != reqKeyA {
		t.Fatalf("unexpected read-only SharedCapDenialEvidence: %+v", d)
	}
	afterBlockedState, err := store.ReadBrokerGrantState(ctx)
	if err != nil || afterBlockedState.Sequence != beforeState.Sequence || len(afterBlockedState.Grants) != len(beforeState.Grants) {
		t.Fatalf("read-only shared-cap evidence mutated ledger: seq %d->%d grants %d->%d",
			beforeState.Sequence, afterBlockedState.Sequence, len(beforeState.Grants), len(afterBlockedState.Grants))
	}

	// 3. Race regression: A's slot becomes free AFTER the planning decision and
	// BEFORE evidence collection. Evidence collection must NOT silently issue a grant.
	raced, err := grantCycleWithSharedCapEvidence(ctx, store, demandClient, opt, time.Minute, reqKeyA, func() {
		rawDB, dErr := sql.Open("sqlite3", dbPath)
		if dErr != nil {
			t.Errorf("open raw sqlite for release race: %v", dErr)
			return
		}
		defer rawDB.Close()
		releasedAt := time.Now().UTC()
		absence := strings.Repeat("d", 64)
		record, dErr := json.Marshal(admission.Release{Request: planA.Request, AbsenceDigest: absence, ReleasedAt: releasedAt})
		if dErr != nil {
			t.Errorf("marshal release tombstone during race: %v", dErr)
			return
		}
		if _, dErr := rawDB.ExecContext(ctx, `INSERT INTO releases(request_key,pool,host,cpu,ram,disk,runners,absence_digest,record,released_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			reqKeyA, poolA, "host", jobResources.CPU, jobResources.RAM, jobResources.Disk, jobResources.Runners, absence, record, releasedAt.Format(time.RFC3339Nano)); dErr != nil {
			t.Errorf("insert release tombstone during race: %v", dErr)
		}
	})
	if err != nil {
		t.Fatalf("raced GrantCycleWithSharedCapEvidence returned error: %v", err)
	}
	if len(raced.Cycle.Grants) != 0 || len(raced.SharedCapDenials) != 0 {
		t.Fatalf("slot freeing before evidence collection must emit 0 grants and 0 denials, got %+v", raced)
	}
	afterRaceState, err := store.ReadBrokerGrantState(ctx)
	if err != nil || len(afterRaceState.Grants) != 1 || afterRaceState.Grants[0].ID != first.Grants[0].ID ||
		afterRaceState.Grants[0].State != "consumed" || afterRaceState.Grants[0].RequestKey != reqKeyA {
		t.Fatalf("evidence collection silently issued a grant when slot freed: grants=%+v (err=%v)", afterRaceState.Grants, err)
	}

	// 4. Normal grant issuance is preserved on the next cycle now that the slot is free.
	admittedB, err := GrantCycleWithSharedCapEvidence(ctx, store, demandClient, opt, time.Minute, reqKeyA)
	if err != nil || len(admittedB.Cycle.Grants) != 1 || admittedB.Cycle.Grants[0].Spec.Authority != authB || len(admittedB.SharedCapDenials) != 0 {
		t.Fatalf("expected normal grant issuance for Repo B after slot freed, got %+v (err=%v)", admittedB, err)
	}
}
