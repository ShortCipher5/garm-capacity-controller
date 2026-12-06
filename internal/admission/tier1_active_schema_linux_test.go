//go:build linux

package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func tier1ActiveTestConfig(poolA, poolB string) Config {
	budget := Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	return Config{
		MaxObservationAge: time.Hour,
		Global:            budget,
		Hosts:             map[string]Host{"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]Pool{
			poolA: {Budget: budget, Hosts: []string{"host-a"}},
			poolB: {Budget: budget, Hosts: []string{"host-a"}},
		},
	}
}

func tier1ReadLineageFile(t *testing.T, idPath string) string {
	t.Helper()
	raw, err := os.ReadFile(idPath)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(raw), "\n")
}

func TestTier1ActiveFreshInitializeAndMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const (
		poolA = "11111111-1111-4111-8111-111111111111"
		poolB = "66666666-6666-4666-8666-666666666666"
	)
	dbPath := filepath.Join(dir, "active-tier1.db")
	idPath := filepath.Join(dir, "active-tier1.id")

	if err := InitializeActiveTier1SQLite(ctx, dbPath, idPath, tier1ActiveTestConfig(poolA, poolB)); err != nil {
		t.Fatalf("InitializeActiveTier1SQLite failed: %v", err)
	}

	// Ordinary v32 runtime opener MUST refuse the v33 active Tier 1 ledger so
	// gateway processes cannot open the canonical active ledger for writes.
	if s, err := OpenRuntimeSQLite(dbPath, idPath); err == nil || s != nil {
		if s != nil {
			s.Close()
		}
		t.Fatalf("ordinary OpenRuntimeSQLite unexpectedly opened v33 active Tier 1 ledger")
	}

	// Re-running MigrateActiveTier1SQLite on an exact v33 ledger is idempotent.
	if err := MigrateActiveTier1SQLite(ctx, dbPath, idPath); err != nil {
		t.Fatalf("idempotent MigrateActiveTier1SQLite failed: %v", err)
	}

	// Opening as active writer BEFORE explicit activation must fail closed.
	if s, err := OpenActiveTier1WriterSQLite(ctx, dbPath, idPath, strings.Repeat("a", 64)); !errors.Is(err, ErrTier1NotActivated) || s != nil {
		if s != nil {
			s.Close()
		}
		t.Fatalf("expected ErrTier1NotActivated before activation, got s=%v err=%v", s, err)
	}

	// Verify immutable runtime_kind='active' and v33 catalog.
	unact, err := OpenActiveTier1UnactivatedSQLite(ctx, dbPath, idPath)
	if err != nil {
		t.Fatalf("OpenActiveTier1UnactivatedSQLite failed: %v", err)
	}
	defer unact.Close()
	if !unact.RuntimeLineageBound() || !unact.ActiveTier1WriterBound() {
		t.Fatal("expected active Tier 1 writer lineage binding")
	}
	var version int
	var kind, lineage string
	if err := unact.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != sqliteTier1ActiveVersion {
		t.Fatalf("expected user_version=%d, got %d (%v)", sqliteTier1ActiveVersion, version, err)
	}
	if err := unact.db.QueryRow("SELECT lineage_id,runtime_kind FROM ledger_lineage WHERE id=1").Scan(&lineage, &kind); err != nil || kind != "active" || lineage != tier1ReadLineageFile(t, idPath) {
		t.Fatalf("unexpected lineage row: lineage=%q kind=%q err=%v", lineage, kind, err)
	}
}

func TestTier1ActiveExistingV32MigrationPreservesAllStateAndActivationChecks(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const (
		controllerID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		poolA        = "11111111-1111-4111-8111-111111111111"
		repoA        = "22222222-2222-4222-8222-222222222222"
		poolB        = "66666666-6666-4666-8666-666666666666"
		repoB        = "77777777-7777-4777-8777-777777777777"
		groupID      = "88888888-8888-4888-8888-888888888888"
	)

	dbPath := filepath.Join(dir, "existing-active.db")
	idPath := filepath.Join(dir, "existing-active.id")
	if err := InitializeSQLite(dbPath, idPath, tier1ActiveTestConfig(poolA, poolB)); err != nil {
		t.Fatalf("InitializeSQLite failed: %v", err)
	}
	lineageID := tier1ReadLineageFile(t, idPath)

	// Open the existing v32 active runtime ledger and populate real domains,
	// profiles, shared-group policy, charged reservations, an execution plan,
	// and a release tombstone before migrating.
	store, err := OpenRuntimeSQLite(dbPath, idPath)
	if err != nil {
		t.Fatalf("OpenRuntimeSQLite failed: %v", err)
	}

	domain := strings.Repeat("d", 64)
	files := map[string]string{"bin/Runner.Listener": strings.Repeat("1", 64), "bin/Runner.Listener.dll": strings.Repeat("2", 64)}
	rawFiles, _ := json.Marshal(files)
	img := protectedboot.ImageDescriptor{
		InitSHA256: strings.Repeat("3", 64), LauncherSHA256: strings.Repeat("4", 64),
		BundleDigest: protectedboot.Hash(rawFiles), RunnerRelease: "2.321.0", UID: 1001, GID: 1001, Files: files,
	}
	poolSpec := nativeapi.Pool{
		Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("f", 64),
		Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"},
		StoragePool: "storage", Bridge: "bridge", ZFSDataset: "private", ProtectedImage: &img,
	}
	policy, err := nativeapi.NewPolicy(nativeapi.PolicySpec{
		Version: nativeapi.ProtectedPolicyVersion, Controller: controllerID, Host: "host-a", DomainID: domain,
		NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: "6.0.4",
		Pools: map[string]nativeapi.Pool{poolA: poolSpec, poolB: poolSpec},
	})
	if err != nil {
		t.Fatal(err)
	}

	var desc nativeidentity.Descriptor
	ownerSrv, ownerCliTLS, ownerAuthTLS := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == nativeidentity.Path {
			_ = json.NewEncoder(w).Encode(desc)
			return
		}
		w.WriteHeader(404)
	}))
	desc = nativeidentity.Descriptor{
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf:     nativeidentity.Fingerprint(ownerSrv.TLS.Certificates[0].Certificate[0]),
		OwnerClientLeaf:     nativeidentity.Fingerprint(ownerAuthTLS.Certificates[0].Certificate[0]),
		NativeServerKey:     strings.Repeat("e", 64),
		NativeOrigin:        nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)),
		NativeScope:         nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")),
		NativeServerName:    "tier1-host-a",
		NativeServerVersion: "6.0.4",
	}
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	obsDesc, err := nativeidentity.Observe(ctx, nativeidentity.Configuration{
		Endpoint: ownerSrv.URL, TLS: ownerCliTLS, DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf: desc.OwnerServerLeaf, OwnerClientLeaf: desc.OwnerClientLeaf,
	})
	if err != nil {
		t.Fatal(err)
	}
	hb, err := ObservedNativeHostBinding("host-a", obsDesc)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BindHostIdentities(ctx, fence, []HostBinding{hb}); err != nil {
		t.Fatal(err)
	}
	hostBinding, err := store.LookupHostBinding(ctx, "host-a")
	if err != nil {
		t.Fatal(err)
	}
	domainBinding, err := store.EnrollNativeDomain(ctx, NativeDomainSpec{
		Controller: controllerID, Host: "host-a", HostBindingSequence: hostBinding.Sequence,
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerClientLeaf: desc.OwnerClientLeaf, OwnerServerLeaf: desc.OwnerServerLeaf,
	}, obsDesc)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteReconciliation(ctx, fence, InventorySnapshot{Hosts: []HostObservation{{
		Host: "host-a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true,
	}}}); err != nil {
		t.Fatal(err)
	}

	poolAJSON := map[string]any{
		"id": poolA, "repo_id": repoA, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 2, "min_idle_runners": 0,
		"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-a"}},
		"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	poolBJSON := map[string]any{
		"id": poolB, "repo_id": repoB, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 2, "min_idle_runners": 0,
		"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-b"}},
		"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	stockSrv, stockTrust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("1", 64))
		w.Header().Set(managedsource.ControllerHeader, controllerID)
		switch r.URL.Path {
		case "/api/v1/pools/" + poolA:
			_ = json.NewEncoder(w).Encode(poolAJSON)
		case "/api/v1/pools/" + poolB:
			_ = json.NewEncoder(w).Encode(poolBJSON)
		default:
			w.WriteHeader(404)
		}
	}))
	spki := sha256.Sum256(stockSrv.Certificate().RawSubjectPublicKeyInfo)
	sourcePin := hex.EncodeToString(spki[:])
	obsA, err := stockidentity.Observe(ctx, stockidentity.Configuration{
		Endpoint: stockSrv.URL, Provider: "stock", Pool: poolA, TLS: stockTrust,
		ManagedServerKeyPin: sourcePin, ManagedControllerID: controllerID,
	})
	if err != nil {
		t.Fatal(err)
	}
	obsB, err := stockidentity.Observe(ctx, stockidentity.Configuration{
		Endpoint: stockSrv.URL, Provider: "stock", Pool: poolB, TLS: stockTrust,
		ManagedServerKeyPin: sourcePin, ManagedControllerID: controllerID,
	})
	if err != nil {
		t.Fatal(err)
	}

	stockLeafA := strings.Repeat("5", 64)
	stockLeafB := strings.Repeat("6", 64)
	authA := StockProviderAuthority{Controller: controllerID, PoolID: poolA, ProviderName: "stock", ClientFingerprint: stockLeafA}
	authB := StockProviderAuthority{Controller: controllerID, PoolID: poolB, ProviderName: "stock", ClientFingerprint: stockLeafB}
	if err := store.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	execImg := ExecutionImage{
		Controller: controllerID, Flavor: "small", Image: "prebuilt",
		Fingerprint: strings.Repeat("f", 64), Profiles: []string{"runner"}, Type: "container", Arch: "amd64",
	}
	if _, err := store.RegisterBrokerPoolProfile(ctx, BrokerPoolProfileRequest{
		SourceIdentity: obsA.SourceIdentity(), SizeProfile: "small", Authority: authA, Execution: execImg,
	}, obsA, map[int64]nativeapi.Policy{domainBinding.Sequence: policy}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterBrokerPoolProfile(ctx, BrokerPoolProfileRequest{
		SourceIdentity: obsB.SourceIdentity(), SizeProfile: "small", Authority: authB, Execution: execImg,
	}, obsB, map[int64]nativeapi.Policy{domainBinding.Sequence: policy}); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceBrokerPolicy(ctx, BrokerPolicy{
		Repositories: []BrokerRepositoryPolicy{
			{ID: repoA, Weight: 1, MaxRunners: 2, Pools: []BrokerPoolPolicy{{ID: poolA, MaxRunners: 2}}},
			{ID: repoB, Weight: 1, MaxRunners: 2, Pools: []BrokerPoolPolicy{{ID: poolB, MaxRunners: 2}}},
		},
		Groups: []ServerGroup{{
			ID: groupID, Name: "shared-cap-one",
			Hosts: []string{"host-a"}, Repositories: []string{repoA, repoB}, Pools: []string{},
			Limit: Resources{CPU: 2000, RAM: 2048, Runners: 1},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	// Seed legal v32 history under a one-runner shared cap: admit the old
	// runner first, and prove a second charge is refused until the original
	// tombstone exists. The direct insert only represents a historical v32
	// release in this migration fixture; it does not exercise or approve a
	// physical retirement protocol.
	legacyResources := Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
	execRetired := execImg
	execRetired.Name = "legacy-retired-runner"
	retiredKey := executionKey(execRetired, poolA)
	retiredPlan, err := store.AdmitPlacement(ctx, PlacementRequest{
		Key: retiredKey, Pool: poolA, Resources: legacyResources,
		Execution: execRetired, Hosts: []string{"host-a"}, Strategy: "first_fit",
	})
	if err != nil {
		t.Fatalf("AdmitPlacement(retired) failed: %v", err)
	}

	execCharged := execImg
	execCharged.Name = "legacy-charged-runner"
	chargedKey := executionKey(execCharged, poolA)
	charge := PlacementRequest{
		Key: chargedKey, Pool: poolA, Resources: legacyResources,
		Execution: execCharged, Hosts: []string{"host-a"}, Strategy: "first_fit",
	}
	if _, err := store.AdmitPlacement(ctx, charge); !errors.Is(err, ErrDenied) {
		t.Fatalf("shared cap admitted a second v32 allocation before retirement: %v", err)
	}

	tombstone := Release{Request: retiredPlan.Request, AbsenceDigest: strings.Repeat("7", 64), ReleasedAt: time.Now().UTC()}
	tombstoneRecord, err := json.Marshal(tombstone)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(
		`INSERT INTO releases(request_key,pool,host,cpu,ram,disk,runners,absence_digest,record,released_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		tombstone.Request.Key, tombstone.Request.Pool, tombstone.Request.Host,
		tombstone.Request.Resources.CPU, tombstone.Request.Resources.RAM, tombstone.Request.Resources.Disk,
		tombstone.Request.Resources.Runners, tombstone.AbsenceDigest, tombstoneRecord, tombstone.ReleasedAt.Format(time.RFC3339Nano),
	); err != nil {
		t.Fatalf("insert pre-existing tombstone failed: %v", err)
	}
	if _, err := store.AdmitPlacement(ctx, charge); err != nil {
		t.Fatalf("AdmitPlacement(charged) failed after historical retirement: %v", err)
	}

	preSnap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if preSnap.Allocated.Global != legacyResources || len(preSnap.Reservations) != 2 ||
		preSnap.Reservations[chargedKey].Request.Key != chargedKey ||
		preSnap.Reservations[retiredKey].Request != tombstone.Request {
		t.Fatalf("v32 fixture must contain one charged allocation and one retained retired allocation: %+v", preSnap)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// Execute explicit transactional v32 -> v33 migration.
	if err := MigrateActiveTier1SQLite(ctx, dbPath, idPath); err != nil {
		t.Fatalf("MigrateActiveTier1SQLite(v32->v33) failed: %v", err)
	}

	// Build exact valid activation spec.
	writerAuthID := strings.Repeat("1", 64)
	validSpec := Tier1ActivationSpec{
		Version:             Tier1ActiveActivationVersion,
		LineageID:           lineageID,
		WriterAuthorityID:   writerAuthID,
		ControllerID:        controllerID,
		GatewayClientLeaf:   strings.Repeat("2", 64),
		AllocatorClientLeaf: strings.Repeat("3", 64),
		OperatorClientLeaf:  strings.Repeat("4", 64),
		Owners: []Tier1OwnerIdentityPin{{
			Host: "host-a", DomainBindingSequence: domainBinding.Sequence,
			DomainID: domain, PolicyDigest: policy.Digest(),
			OwnerClientLeaf: desc.OwnerClientLeaf, OwnerServerLeaf: desc.OwnerServerLeaf,
		}},
		Scopes: []Tier1ScopePin{
			{GroupID: groupID, RepositoryID: repoA, PoolID: poolA, Host: "host-a", Authority: authA},
			{GroupID: groupID, RepositoryID: repoB, PoolID: poolB, Host: "host-a", Authority: authB},
		},
		QualificationID: strings.Repeat("9", 64),
	}

	// Missing or mismatched activation inputs MUST stay blocked.
	for _, tc := range []struct {
		name   string
		mutate func(*Tier1ActivationSpec)
	}{
		{"missing qualification id", func(s *Tier1ActivationSpec) { s.QualificationID = "" }},
		{"zero qualification id", func(s *Tier1ActivationSpec) { s.QualificationID = strings.Repeat("0", 64) }},
		{"mismatched lineage id", func(s *Tier1ActivationSpec) { s.LineageID = strings.Repeat("a", 64) }},
		{"role leaf collision", func(s *Tier1ActivationSpec) { s.AllocatorClientLeaf = s.GatewayClientLeaf }},
		{"owner leaf mismatch", func(s *Tier1ActivationSpec) {
			s.Owners = append([]Tier1OwnerIdentityPin(nil), s.Owners...)
			s.Owners[0].OwnerClientLeaf = strings.Repeat("7", 64)
		}},
		{"wrong group id", func(s *Tier1ActivationSpec) {
			s.Scopes = append([]Tier1ScopePin(nil), s.Scopes...)
			s.Scopes[0].GroupID = "99999999-9999-4999-8999-999999999999"
		}},
		{"wrong pool authority", func(s *Tier1ActivationSpec) {
			s.Scopes = append([]Tier1ScopePin(nil), s.Scopes...)
			s.Scopes[0].Authority.ClientFingerprint = strings.Repeat("8", 64)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := validSpec
			tc.mutate(&bad)
			if _, err := ActivateTier1ActiveLedger(ctx, dbPath, idPath, bad); !errors.Is(err, ErrTier1NotActivated) {
				t.Fatalf("expected ErrTier1NotActivated for %s, got %v", tc.name, err)
			}
		})
	}

	// Commit exact valid activation record.
	actRec, err := ActivateTier1ActiveLedger(ctx, dbPath, idPath, validSpec)
	if err != nil {
		t.Fatalf("ActivateTier1ActiveLedger failed: %v", err)
	}
	if actRec.Spec.QualificationID != validSpec.QualificationID || actRec.RecordSequence <= 0 {
		t.Fatalf("unexpected activation record: %+v", actRec)
	}
	// Identical activation retry is idempotent; altered activation refuses.
	if _, err := ActivateTier1ActiveLedger(ctx, dbPath, idPath, validSpec); err != nil {
		t.Fatalf("idempotent activation retry failed: %v", err)
	}
	altered := validSpec
	altered.QualificationID = strings.Repeat("8", 64)
	if _, err := ActivateTier1ActiveLedger(ctx, dbPath, idPath, altered); !errors.Is(err, ErrTier1NotActivated) {
		t.Fatalf("expected ErrTier1NotActivated for altered activation, got %v", err)
	}

	// Wrong writer authority ID MUST be refused.
	if wrong, err := OpenActiveTier1WriterSQLite(ctx, dbPath, idPath, strings.Repeat("f", 64)); !errors.Is(err, ErrTier1WriterAuthority) || wrong != nil {
		if wrong != nil {
			wrong.Close()
		}
		t.Fatalf("expected ErrTier1WriterAuthority for mismatched writer ID, got %v", err)
	}

	// Open with exact writer authority ID and verify ALL v32 data survived!
	activeStore, err := OpenActiveTier1WriterSQLite(ctx, dbPath, idPath, writerAuthID)
	if err != nil {
		t.Fatalf("OpenActiveTier1WriterSQLite failed: %v", err)
	}
	defer activeStore.Close()

	postSnap, err := activeStore.ReadSnapshot(ctx)
	if err != nil {
		t.Fatalf("ReadSnapshot on v33 active store failed: %v", err)
	}
	if postSnap.Allocated.Global != preSnap.Allocated.Global ||
		len(postSnap.Reservations) != len(preSnap.Reservations) ||
		postSnap.Reservations[chargedKey] != preSnap.Reservations[chargedKey] ||
		postSnap.Reservations[retiredKey] != preSnap.Reservations[retiredKey] {
		t.Fatalf("migration did not preserve balances/charges: pre=%+v post=%+v", preSnap.Allocated, postSnap.Allocated)
	}
	gotRelease, err := activeStore.LookupRelease(ctx, retiredKey)
	if err != nil || gotRelease.Request != tombstone.Request || gotRelease.AbsenceDigest != tombstone.AbsenceDigest ||
		!gotRelease.ReleasedAt.Equal(tombstone.ReleasedAt) {
		t.Fatalf("migration did not preserve the exact v32 tombstone: got=%+v err=%v", gotRelease, err)
	}
	if err := activeStore.CheckBrokerAuthority(ctx); err != nil {
		t.Fatalf("CheckBrokerAuthority failed on activated v33 store: %v", err)
	}
	gotAct, gotAuth, err := activeStore.LookupTier1Activation(ctx)
	if err != nil || gotAct.PayloadHash != actRec.PayloadHash || gotAuth.Generation != 1 || gotAuth.Status != "active" || gotAuth.GrantsPaused {
		t.Fatalf("unexpected activation/authority state: act=%+v auth=%+v err=%v", gotAct, gotAuth, err)
	}

	t.Run("pressure lease expires during local mutation rolls back", func(t *testing.T) {
		wall := time.Now().UTC()
		boot := int64(time.Minute)
		window, err := captureTier1PressureWindow(func() (int64, error) { return boot, nil })
		if err != nil {
			t.Fatal(err)
		}
		proof := []*Tier1PlacementPressure{{
			Observed: wall.Add(-time.Second), Issued: wall, Expires: wall.Add(5 * time.Second), Window: window,
		}}
		env := Tier1WriterEnvelope{OperationID: strings.Repeat("f", 64), Generation: gotAuth.Generation,
			Role: Tier1RoleGateway, CallerFingerprint: gotAct.Spec.GatewayClientLeaf,
			OpKind: "admit_stock_placement", RequestDigest: strings.Repeat("a", 64)}
		didWork := false
		_, _, _, err = activeStore.ExecuteActiveTier1Mutation(ctx, env, false,
			func(tx *sql.Tx, _ Tier1ActivationRecord, _ Tier1WriterAuthorityState) ([]byte, error) {
				if err := checkTier1PlacementPressureFresh(wall, proof); err != nil {
					return nil, err
				}
				if err := sqliteAudit(tx, "fixture_pressure_precommit", env.OperationID, wall); err != nil {
					return nil, err
				}
				didWork = true
				// Suspend/elapsed time advances while wall stays unchanged.
				boot += int64(tier1PlacementPressureLifetime)
				return []byte("{}"), nil
			}, func() error { return checkTier1PlacementPressureFresh(wall, proof) },
		)
		var count int
		if !didWork || !errors.Is(err, ErrTier1PlacementPressureUnavailable) ||
			activeStore.Tier1PressureOperationSeen(ctx, env.OperationID) ||
			activeStore.db.QueryRow("SELECT count(*) FROM audit WHERE kind='fixture_pressure_precommit'").Scan(&count) != nil || count != 0 {
			t.Fatalf("expired proof committed side effects: worked=%v audit=%d err=%v", didWork, count, err)
		}
	})

	// Verify immutability/monotonicity SQLite triggers.
	if _, err := activeStore.db.Exec("UPDATE tier1_active_activations SET qualification_id=?", strings.Repeat("8", 64)); err == nil {
		t.Fatal("tier1_active_activations allowed UPDATE")
	}
	if _, err := activeStore.db.Exec("DELETE FROM tier1_active_activations"); err == nil {
		t.Fatal("tier1_active_activations allowed DELETE")
	}
	if _, err := activeStore.db.Exec("UPDATE tier1_writer_authority SET generation=0 WHERE id=1"); err == nil {
		t.Fatal("tier1_writer_authority allowed generation downgrade")
	}
	if _, err := activeStore.db.Exec("UPDATE ledger_lineage SET runtime_kind='offline' WHERE id=1"); err == nil {
		t.Fatal("ledger_lineage allowed runtime_kind change")
	}
}

func TestTier1ActiveMigrationRefusesOfflineArchiveWrongIdentityAndPartialState(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const (
		poolA = "11111111-1111-4111-8111-111111111111"
		poolB = "66666666-6666-4666-8666-666666666666"
	)

	// 1. Offline ledger must never be promoted or modified.
	offlinePath := filepath.Join(dir, "offline.db")
	offlineStore, err := OpenSQLite(offlinePath, tier1ActiveTestConfig(poolA, poolB))
	if err != nil {
		t.Fatal(err)
	}
	var offlineLineage string
	if err := offlineStore.db.QueryRow("SELECT lineage_id FROM ledger_lineage WHERE id=1").Scan(&offlineLineage); err != nil {
		t.Fatal(err)
	}
	if err := offlineStore.Close(); err != nil {
		t.Fatal(err)
	}
	offlineIDPath := filepath.Join(dir, "offline.id")
	if err := os.WriteFile(offlineIDPath, []byte(offlineLineage+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	offlineBefore, err := os.ReadFile(offlinePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := MigrateActiveTier1SQLite(ctx, offlinePath, offlineIDPath); !errors.Is(err, ErrTier1ActiveMigration) {
		t.Fatalf("expected ErrTier1ActiveMigration for offline ledger, got %v", err)
	}
	offlineAfter, err := os.ReadFile(offlinePath)
	if err != nil || !bytes.Equal(offlineBefore, offlineAfter) {
		t.Fatal("failed offline migration modified ledger bytes")
	}

	// 2. Active ledger with wrong identity file must be refused unchanged.
	activePath := filepath.Join(dir, "active.db")
	activeIDPath := filepath.Join(dir, "active.id")
	if err := InitializeSQLite(activePath, activeIDPath, tier1ActiveTestConfig(poolA, poolB)); err != nil {
		t.Fatal(err)
	}
	wrongIDPath := filepath.Join(dir, "wrong.id")
	if err := os.WriteFile(wrongIDPath, []byte(strings.Repeat("a", 64)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	activeBefore, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := MigrateActiveTier1SQLite(ctx, activePath, wrongIDPath); !errors.Is(err, ErrTier1ActiveMigration) {
		t.Fatalf("expected ErrTier1ActiveMigration for wrong identity, got %v", err)
	}
	activeAfter, err := os.ReadFile(activePath)
	if err != nil || !bytes.Equal(activeBefore, activeAfter) {
		t.Fatal("failed wrong-identity migration modified ledger bytes")
	}

	// 3. Archive/backup artifact must be refused.
	backupPath := filepath.Join(dir, "backup.db")
	if err := BackupSQLiteFile(ctx, activePath, backupPath); err != nil {
		t.Fatal(err)
	}
	if err := MigrateActiveTier1SQLite(ctx, backupPath, activeIDPath); !errors.Is(err, ErrTier1ActiveMigration) {
		t.Fatalf("expected ErrTier1ActiveMigration for backup archive, got %v", err)
	}

	// 4. Stray partial Tier 1 table on v32 active ledger must roll back without changing version.
	partialPath := filepath.Join(dir, "partial-active.db")
	partialIDPath := filepath.Join(dir, "partial-active.id")
	if err := InitializeSQLite(partialPath, partialIDPath, tier1ActiveTestConfig(poolA, poolB)); err != nil {
		t.Fatal(err)
	}
	rawDB, err := sql.Open("sqlite3", partialPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec("CREATE TABLE tier1_active_activations (id INTEGER PRIMARY KEY) STRICT"); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	rawDB.Close()
	if err := MigrateActiveTier1SQLite(ctx, partialPath, partialIDPath); !errors.Is(err, ErrTier1ActiveMigration) {
		t.Fatalf("expected ErrTier1ActiveMigration for partial stray table, got %v", err)
	}
	checkDB, err := sql.Open("sqlite3", partialPath)
	if err != nil {
		t.Fatal(err)
	}
	defer checkDB.Close()
	var ver int
	if err := checkDB.QueryRow("PRAGMA user_version").Scan(&ver); err != nil || ver != sqliteCurrentVersion {
		t.Fatalf("partial migration altered user_version to %d (%v)", ver, err)
	}
}
