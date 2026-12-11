//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// openDirLaneReservationStore builds a minimal activated active-writer store
// for the lane reservation tests, reusing the package activation helpers.
func openDirLaneReservationStore(t *testing.T) (*SQLiteStore, Tier1WriterEnvelope) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const pool = "11111111-1111-4111-8111-111111111111"
	ledger, identity := filepath.Join(dir, "lane.db"), filepath.Join(dir, "lane.id")
	const group = "88888888-8888-4888-8888-888888888888"
	f, req, obs, policies := poolProfileFixtureOnStore(t, time.Hour, func(c Config) *SQLiteStore {
		if err := InitializeSQLite(ledger, identity, c); err != nil {
			t.Fatal(err)
		}
		s, err := OpenRuntimeSQLite(ledger, identity)
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
	profile, err := f.store.RegisterBrokerPoolProfile(ctx, req, obs, policies)
	if err != nil {
		t.Fatal(err)
	}
	state, err := f.store.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg := state.Config
	cfg.Global.Disk = 16384
	host := cfg.Hosts["a"]
	host.Budget.Disk = 16384
	cfg.Hosts["a"] = host
	rawConfig, _ := json.Marshal(cfg)
	if _, err = f.store.db.Exec("UPDATE metadata SET config=? WHERE id=1", rawConfig); err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, f.store, nil)
	if err = f.store.ReplaceBrokerPolicy(ctx, BrokerPolicy{Repositories: []BrokerRepositoryPolicy{{ID: profile.Repository, Weight: 1, MaxRunners: 4, Pools: []BrokerPoolPolicy{{ID: pool, MaxRunners: 4}}}},
		Groups: []ServerGroup{{ID: group, Name: "shared", Hosts: []string{"a"}, Repositories: []string{profile.Repository}, Pools: []string{}, Limit: Resources{CPU: 4000, RAM: 8192, Runners: 1}}}}); err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, f.store, nil)
	if err = f.store.Close(); err != nil {
		t.Fatal(err)
	}
	if err = MigrateActiveTier1SQLite(ctx, ledger, identity); err != nil {
		t.Fatal(err)
	}
	initial, err := OpenActiveTier1UnactivatedSQLite(ctx, ledger, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer initial.Close()
	spec := Tier1ActivationSpec{
		Version: Tier1ActiveActivationVersion, LineageID: tier1ReadLineageFile(t, identity), ControllerID: "controller",
		WriterAuthorityID: strings.Repeat("1", 64), GatewayClientLeaf: strings.Repeat("2", 64),
		AllocatorClientLeaf: strings.Repeat("3", 64), OperatorClientLeaf: strings.Repeat("4", 64),
		QualificationID: strings.Repeat("5", 64),
		Owners: []Tier1OwnerIdentityPin{{
			Host: "a", DomainBindingSequence: 1, DomainID: strings.Repeat("6", 64), PolicyDigest: strings.Repeat("7", 64),
			OwnerClientLeaf: strings.Repeat("8", 64), OwnerServerLeaf: strings.Repeat("9", 64),
		}},
		Scopes: []Tier1ScopePin{{
			GroupID: "88888888-8888-4888-8888-888888888888", RepositoryID: profile.Repository, PoolID: pool, Host: "a", StorageBackend: nativeidentity.DirStorageBackend,
			Authority: profile.Authority,
		}},
	}
	raw, hash, err := canonicalTier1ActivationPayload(spec)
	if err != nil || ValidateTier1ActivationSpec(spec) != nil {
		t.Fatalf("invalid test activation: %v", err)
	}
	if err := initial.transaction(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC()
		seq, err := nativeAuditSequence(tx, tier1ActiveActivationAudit, spec.QualificationID, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO tier1_active_activations VALUES(1,?,?,?,?,?,?,?)`,
			spec.LineageID, spec.WriterAuthorityID, spec.ControllerID, spec.QualificationID, raw, hash, seq); err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO tier1_writer_authority VALUES(1,1,?,'active',0,?,?)`,
			spec.WriterAuthorityID, seq, now.Format(time.RFC3339Nano))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s, err := OpenActiveTier1WriterSQLite(ctx, ledger, identity, spec.WriterAuthorityID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	_, auth, err := s.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	base := Tier1WriterEnvelope{Generation: auth.Generation, Role: Tier1RoleOwner,
		CallerFingerprint: spec.Owners[0].OwnerClientLeaf, RequestDigest: strings.Repeat("b", 64)}
	envOp := func(op string) Tier1WriterEnvelope {
		base.OperationID = op
		return base
	}
	return s, envOp(strings.Repeat("c", 64))
}

func laneReservationFixture(laneID string, epoch uint64, repo, workflow int64) DirLaneReservation {
	return DirLaneReservation{
		LaneID: laneID, Controller: "controller", GroupID: "88888888-8888-4888-8888-888888888888",
		Host: "a", Epoch: epoch, RepositoryNumericID: repo, Pool: profilePool, RequestKey: laneID,
		WorkflowDefinitionID: workflow, WorkflowJobID: int64(7000 + epoch),
	}
}

func TestDirLaneReservationAtomicClaimAndRecovery(t *testing.T) {
	ctx := context.Background()
	s, env := openDirLaneReservationStore(t)
	h := func(c byte) string { return strings.Repeat(string(c), 64) }

	a := laneReservationFixture(h('a'), 1, 101, 9001)
	got, replay, _, err := s.ReserveDirLane(ctx, env, a)
	if err != nil || replay || got.State != "reserved" {
		t.Fatalf("reserve A = %+v replay=%v err=%v", got, replay, err)
	}

	// A second lane for the same group loses atomically.
	b := laneReservationFixture(h('b'), 1, 102, 9001)
	envB := env
	envB.OperationID = h('d')
	envB.RequestDigest = h('e')
	if _, _, _, err := s.ReserveDirLane(ctx, envB, b); !errors.Is(err, ErrDirLaneCapacityHeld) {
		t.Fatalf("reserve B err = %v, want capacity held", err)
	}

	// Lost ACK: A re-reserves with the same lane identity and recovers the
	// original row (operation-id replay returns it without a second claim).
	got2, replay2, _, err := s.ReserveDirLane(ctx, env, a)
	if err != nil || got2.LaneID != got.LaneID || got2.State != "reserved" {
		t.Fatalf("A retry = %+v replay=%v err=%v", got2, replay2, err)
	}
	rows, err := s.ReadDirLaneReservations(ctx, a.GroupID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("active reservations = %d err=%v, want exactly 1", len(rows), err)
	}

	// Stale ownership: the same lane id bound to different work refuses when
	// presented as a new operation (a plain retry replays the original).
	stale := a
	stale.RepositoryNumericID = 999
	staleEnv := env
	staleEnv.OperationID = strings.Repeat("d", 64)
	staleEnv.RequestDigest = strings.Repeat("e", 64)
	if _, _, _, err := s.ReserveDirLane(ctx, staleEnv, stale); !errors.Is(err, ErrGuardedDirLifecycle) {
		t.Fatalf("stale ownership err = %v, want lifecycle refusal", err)
	}

	// A refused request leaves a bounded observation with its original operation ID.
	if err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		v := fleetSummary(tx, true, s.now())
		if v == nil || v.Waits == nil || len(*v.Waits) != 1 {
			t.Fatalf("missing wait observation: %+v", v)
		}
		w := (*v.Waits)[0]
		if w.OperationID != envB.OperationID || w.RequestKey != b.RequestKey || w.Reason == "" || w.JobID != strconv.FormatInt(b.WorkflowJobID, 10) {
			t.Fatalf("wait observation is not the refused request: %+v", w)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Transfer: consuming A's reservation in a grant-shaped transaction
	// hands the slot to the placement charge. From here the charge occupies
	// the slot until its verified release, so the consumed row can never be
	// released through the reservation path.
	if err := s.transaction(ctx, func(tx *sql.Tx) error {
		return consumeDirLaneReservation(tx, nativeidentity.DirAllocation{GroupID: a.GroupID, Host: a.Host, Controller: a.Controller, GARMPoolID: a.Pool, RequestKey: a.RequestKey}, Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1})
	}); err != nil {
		t.Fatal(err)
	}
	releaseEnv := env
	releaseEnv.OperationID = strings.Repeat("f", 64)
	if _, _, err := s.ReleaseDirLane(ctx, releaseEnv, a.LaneID); !errors.Is(err, ErrGuardedDirLifecycle) {
		t.Fatalf("release of consumed err = %v, want lifecycle refusal", err)
	}
	// An unknown ID has no proof of an exact release.
	if _, _, err := s.ReleaseDirLane(ctx, releaseEnv, b.LaneID); !errors.Is(err, ErrGuardedDirLifecycle) {
		t.Fatalf("unknown release: %v", err)
	}
}

func TestDirLaneReservationReleaseRequiresOriginalProof(t *testing.T) {
	s, env := openDirLaneReservationStore(t)
	a := laneReservationFixture(strings.Repeat("a", 64), 1, 101, 9001)
	if _, _, _, err := s.ReserveDirLane(t.Context(), env, a); err != nil {
		t.Fatal(err)
	}
	env.OperationID = strings.Repeat("e", 64)
	if _, _, err := s.ReleaseDirLane(t.Context(), env, a.LaneID); !errors.Is(err, ErrGuardedDirLifecycle) {
		t.Fatalf("unproven release: %v", err)
	}
	rows, err := s.ReadDirLaneReservations(t.Context(), a.GroupID)
	if err != nil || len(rows) != 1 || rows[0].State != "reserved" {
		t.Fatalf("held reservation: %+v %v", rows, err)
	}
}

// TestDirLaneReservationConcurrentClaim hammers the claim from parallel
// callers sharing one ledger: exactly one lane wins the group slot.
func TestDirLaneReservationConcurrentClaim(t *testing.T) {
	ctx := context.Background()
	s, env := openDirLaneReservationStore(t)
	const lanes = 8
	winners := make(chan string, lanes)
	errs := make(chan error, lanes)
	for i := 0; i < lanes; i++ {
		go func(i int) {
			lane := DirLaneReservation{
				LaneID: fmt.Sprintf("a1b2%060x", i+1), Controller: "controller",
				GroupID: "88888888-8888-4888-8888-888888888888", Host: "a",
				Pool: profilePool, RequestKey: fmt.Sprintf("a1b2%060x", i+1), Epoch: 1, RepositoryNumericID: int64(101 + i), WorkflowDefinitionID: 9001, WorkflowJobID: int64(7000 + i),
			}
			// Each contender presents its own deterministic operation id, as a
			// real provisioner does; contention resolves on the unique index.
			callEnv := env
			callEnv.OperationID = lane.LaneID
			if _, replay, _, err := s.ReserveDirLane(ctx, callEnv, lane); err == nil && !replay {
				winners <- lane.LaneID
			} else if errors.Is(err, ErrDirLaneCapacityHeld) || (err == nil && replay) {
				errs <- nil
			} else {
				errs <- err
			}
		}(i)
	}
	won := 0
	for i := 0; i < lanes; i++ {
		select {
		case <-winners:
			won++
		case err := <-errs:
			if err != nil {
				t.Fatalf("unexpected reserve error: %v", err)
			}
		}
	}
	if won != 1 {
		t.Fatalf("concurrent winners = %d, want exactly 1", won)
	}
	rows, err := s.ReadDirLaneReservations(ctx, "88888888-8888-4888-8888-888888888888")
	if err != nil || len(rows) != 1 {
		t.Fatalf("active reservations = %d err=%v, want 1", len(rows), err)
	}
}

func TestDirLaneUpgradePreservesJobsAndReplacesCapOneIndex(t *testing.T) {
	s, env := openDirLaneReservationStore(t)
	old := laneReservationFixture(strings.Repeat("a", 64), 1, 101, 9001)
	err := s.transaction(t.Context(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(dirLaneReservationTable); err != nil {
			return err
		}
		if _, err := tx.Exec(legacyDirLaneGroupIndex); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT INTO guarded_dir_lane_reservations VALUES(?,?,?,?,?,?,?,?,?,?,'released',1,0)", old.LaneID, old.Controller, old.GroupID, old.Host, old.Epoch, old.RepositoryNumericID, old.WorkflowDefinitionID, old.WorkflowJobID, "", "")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	next := old
	next.LaneID, next.RequestKey, next.Epoch = strings.Repeat("d", 64), strings.Repeat("e", 64), 2
	if _, _, _, err := s.ReserveDirLane(t.Context(), env, next); !errors.Is(err, ErrDirLaneCapacityHeld) {
		t.Fatalf("re-staged released job: %v", err)
	}
	next.WorkflowJobID++
	if _, _, _, err := s.ReserveDirLane(t.Context(), env, next); err != nil {
		t.Fatal(err)
	}
	var previous, hostIndex int
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='dir_lane_one_active_per_group'").Scan(&previous); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='dir_lane_one_live_per_host'").Scan(&hostIndex); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ReadDirLaneReservations(t.Context(), old.GroupID)
	if err != nil || previous != 0 || hostIndex != 1 || len(rows) != 2 || rows[0].State != "released" || rows[1].State != "reserved" {
		t.Fatalf("upgrade changed history %+v %v", rows, err)
	}
}

func TestActiveLegacyLanePreservesFenceAndRequiresReconciliation(t *testing.T) {
	for _, state := range []string{"reserved", "consumed"} {
		t.Run(state, func(t *testing.T) {
			store, env := openDirLaneReservationStore(t)
			old := laneReservationFixture(strings.Repeat("a", 64), 1, 101, 9001)
			err := store.transaction(t.Context(), func(tx *sql.Tx) error {
				if _, e := tx.Exec(dirLaneReservationTable); e != nil {
					return e
				}
				if _, e := tx.Exec(legacyDirLaneGroupIndex); e != nil {
					return e
				}
				_, e := tx.Exec("INSERT INTO guarded_dir_lane_reservations VALUES(?,?,?,?,?,?,?,?,?, ?, ?,1,0)", old.LaneID, old.Controller, old.GroupID, old.Host, old.Epoch, old.RepositoryNumericID, old.WorkflowDefinitionID, old.WorkflowJobID, "", "", state)
				return e
			})
			if err != nil {
				t.Fatal(err)
			}
			next := old
			next.LaneID = strings.Repeat("c", 64)
			next.RequestKey = strings.Repeat("d", 64)
			next.WorkflowJobID++
			if _, _, _, err := store.ReserveDirLane(t.Context(), env, next); !errors.Is(err, ErrDirLaneUpgradeRequired) {
				t.Fatalf("reserve %v", err)
			}
			if _, _, err := store.ReadBrokerPlanningState(t.Context()); !errors.Is(err, ErrDirLaneUpgradeRequired) {
				t.Fatalf("planning %v", err)
			}
			rows, err := store.ReadDirLaneReservations(t.Context(), old.GroupID)
			if err != nil || len(rows) != 1 || rows[0].State != state || rows[0].Pool != "" || rows[0].RequestKey != "" {
				t.Fatalf("legacy ownership changed: %+v %v", rows, err)
			}
			var idx int
			if err := store.db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='dir_lane_one_active_per_group'").Scan(&idx); err != nil || idx != 1 {
				t.Fatalf("legacy fence %d %v", idx, err)
			}
		})
	}
}

func TestPlannedLaneWaitDoesNotReserveAndOriginalAwardReplays(t *testing.T) {
	ctx := t.Context()
	s, env := openDirLaneReservationStore(t)
	until := time.Now().Add(time.Minute)
	current := func(id string) Tier1WriterEnvelope {
		x := env
		state, err := s.ReadBrokerGrantState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		x.OperationID = evidenceDigest([]byte(id))
		x.RequestDigest = evidenceDigest([]byte(id + "-body"))
		x.ExpectedSequence, x.RequireSequence = state.Sequence, true
		return x
	}
	a := laneReservationFixture(strings.Repeat("a", 64), 1, 101, 9001)
	b := laneReservationFixture(strings.Repeat("b", 64), 2, 101, 9001)
	if _, _, _, err := s.ReserveDirLane(ctx, current("observe-free"), a, DirLanePlanFence{Until: until, WaitOnly: true}); !errors.Is(err, ErrDirLaneCapacityHeld) {
		t.Fatalf("observation cannot reserve a free slot: %v", err)
	}
	stale := current("stale")
	stale.ExpectedSequence--
	if _, _, _, err := s.ReserveDirLane(ctx, stale, a, DirLanePlanFence{Until: until}); !errors.Is(err, ErrBrokerConflict) {
		t.Fatalf("stale snapshot: %v", err)
	}
	if _, _, _, err := s.ReserveDirLane(ctx, current("expired"), a, DirLanePlanFence{Until: time.Now().Add(-time.Minute)}); !errors.Is(err, ErrBrokerConflict) {
		t.Fatalf("expired observation: %v", err)
	}
	award := current("award")
	row, _, _, err := s.ReserveDirLane(ctx, award, a, DirLanePlanFence{Until: until})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = s.ReserveDirLane(ctx, current("wait"), b, DirLanePlanFence{Until: until, WaitOnly: true}); !errors.Is(err, ErrDirLaneCapacityHeld) {
		t.Fatalf("expected recorded capacity refusal: %v", err)
	}
	snapshot, err := s.ReadSnapshot(ctx)
	if err != nil || snapshot.FleetSummary == nil || snapshot.FleetSummary.Waits == nil || len(*snapshot.FleetSummary.Waits) != 1 {
		t.Fatalf("wait missing: %+v %v", snapshot.FleetSummary, err)
	}
	again, replay, _, err := s.ReserveDirLane(ctx, award, a, DirLanePlanFence{Until: until})
	if err != nil || !replay || row != again {
		t.Fatalf("original award lost: %+v %t %v", again, replay, err)
	}
}

// Both pools share one commissioned group and sizing class. Exercise separate
// constraints against an already retained competitor before any native binding.
func TestPendingBirthCapacityIncludesCompetingPoolAndSizeClass(t *testing.T) {
	const (
		group = "88888888-8888-4888-8888-888888888888"
		repo  = "22222222-2222-4222-8222-222222222222"
		other = "33333333-3333-4333-8333-333333333333"
	)
	size := Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
	budget := Resources{CPU: 4000, RAM: 4096, Disk: 16384, Runners: 4}
	for _, test := range []struct{ key, want string }{{"available", ""}, {"global", "placement_budget"}, {"physical host", "placement_budget"}, {"group", "group_budget"}, {"repository", "repository_or_pool_limit"}, {"size", "repository_or_pool_limit"}} {
		t.Run(test.key, func(t *testing.T) {
			policy := BrokerPolicy{Repositories: []BrokerRepositoryPolicy{{ID: repo, Weight: 1, MaxRunners: 4, Pools: []BrokerPoolPolicy{{ID: profilePool, MaxRunners: 4}, {ID: other, MaxRunners: 4}}}},
				Groups: []ServerGroup{{ID: group, Name: "First runners", Hosts: []string{"a"}, Repositories: []string{repo}, Pools: []string{}, Limit: budget, ProfileLimits: map[string]int64{"small": 4}}}}
			glob, host := budget, budget
			switch test.key {
			case "global":
				glob.CPU = size.CPU
			case "physical host":
				host.Disk = size.Disk
			case "group":
				policy.Groups[0].Limit.RAM = size.RAM
			case "repository":
				policy.Repositories[0].MaxRunners = 1
				for i := range policy.Repositories[0].Pools {
					policy.Repositories[0].Pools[i].MaxRunners = 1
				}
			case "size":
				policy.Groups[0].ProfileLimits["small"] = 1
			}
			idx, err := indexGroups(policy)
			if err != nil {
				t.Fatal(err)
			}
			shared := &sharedAdmission{groups: idx, repoLimits: map[string]int64{repo: policy.Repositories[0].MaxRunners}, poolLimits: map[string]int64{profilePool: policy.Repositories[0].Pools[0].MaxRunners}, runners: map[string]int64{}, profileRunners: map[string]map[string]int64{}, pending: map[string]PendingBirthPool{profilePool: {Host: "a", Repository: repo, SizeProfile: "small", Resources: size}, other: {Host: "a", Repository: repo, SizeProfile: "small", Resources: size}}}
			shared.recordRunners(other, 1)
			held := Allocations{Global: size, Hosts: map[string]Resources{"a": size}, Pools: map[string]Resources{other: size}}
			cfg := Config{Global: glob, Hosts: map[string]Host{"a": {Budget: host, Mode: "enabled", Healthy: true}}, Pools: map[string]Pool{profilePool: {Hosts: []string{"a"}, Budget: budget}}}
			request := DirLaneReservation{Host: "a", Pool: profilePool}
			err = pendingBirthCapacity(request, size, cfg, held, shared)
			if test.want == "" && err != nil || test.want != "" && (err == nil || err.Error() != test.want) {
				t.Fatalf("capacity refusal %v, want %q", err, test.want)
			}
		})
	}
}
