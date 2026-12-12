package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBrokerPolicyCASAndValidation(t *testing.T) {
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	ctx := context.Background()
	p, err := s.BrokerPolicy(ctx)
	if err != nil || p.Revision != 0 || p.Repositories == nil {
		t.Fatalf("initial %+v %v", p, err)
	}
	p.Repositories = []BrokerRepositoryPolicy{{ID: "11111111-1111-4111-8111-111111111111", Weight: 1, MaxRunners: 5, Pools: []BrokerPoolPolicy{{ID: "22222222-2222-4222-8222-222222222222", MaxRunners: 4, WarmIdle: 1}}}}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.ReplaceBrokerPolicy(ctx, p)
			if err == nil {
				wins.Add(1)
			} else if !errors.Is(err, ErrBrokerConflict) {
				t.Errorf("write %v", err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("writers won %d", wins.Load())
	}
	got, err := s.BrokerPolicy(ctx)
	if err != nil || got.Revision != 1 || got.Repositories[0].Weight != 1 {
		t.Fatalf("read %+v %v", got, err)
	}
	if err := s.ReplaceBrokerPolicy(ctx, p); !errors.Is(err, ErrBrokerConflict) {
		t.Fatalf("lost response replay %v", err)
	}
	got.Repositories[0].Pools[0].WarmIdle = 5
	if err := s.ReplaceBrokerPolicy(ctx, got); !errors.Is(err, ErrDenied) {
		t.Fatalf("idle over cap %v", err)
	}
	got.Repositories[0].Pools[0].WarmIdle = 0
	got.Repositories = append(got.Repositories, got.Repositories[0])
	if ValidateBrokerPolicy(got) == nil {
		t.Fatal("duplicate accepted")
	}
}

func TestBrokerPolicySurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.db")
	s, err := OpenSQLite(path, fixture(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	p := BrokerPolicy{Revision: 0, Repositories: []BrokerRepositoryPolicy{}}
	if err = s.ReplaceBrokerPolicy(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenSQLite(path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.BrokerPolicy(context.Background())
	if err != nil || got.Revision != 1 {
		t.Fatalf("reopen %+v %v", got, err)
	}
	if err = s.ReplaceBrokerPolicy(context.Background(), p); !errors.Is(err, ErrBrokerConflict) {
		t.Fatalf("restart replay %v", err)
	}
}

func TestBrokerPreparedPolicyAuthorityPauseBackup(t *testing.T) {
	ctx := context.Background()
	const repo = "11111111-1111-4111-8111-111111111111"
	const pool = "22222222-2222-4222-8222-222222222222"
	const group = "33333333-3333-4333-8333-333333333333"
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	p := BrokerPolicy{Repositories: []BrokerRepositoryPolicy{{ID: repo, Weight: 1, MaxRunners: 2, Pools: []BrokerPoolPolicy{{ID: pool, MaxRunners: 1}}}}, Groups: []ServerGroup{{ID: group, Name: "shared", Hosts: []string{"a"}, Repositories: []string{repo}, Pools: []string{}, Limit: fixture(time.Now()).Global}}}
	target := &p.Repositories[0].Pools[0]
	if raw, err := json.Marshal(target); err != nil || strings.Contains(string(raw), "min_prepared") {
		t.Fatalf("legacy policy encoding: %s %v", raw, err)
	}
	for _, bad := range []BrokerPoolPolicy{{ID: pool, MaxRunners: 1, MinPrepared: -1}, {ID: pool, MaxRunners: 2, MinPrepared: 2}, {ID: pool, MaxRunners: 0, MinPrepared: 1}, {ID: pool, MaxRunners: 1, MinPrepared: 1, WarmIdle: 1}} {
		*target = bad
		if ValidateBrokerPolicy(p) == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	*target = BrokerPoolPolicy{ID: pool, MaxRunners: 1, MinPrepared: 1}
	if err := s.ReplaceBrokerPolicy(ctx, p); !errors.Is(err, ErrDenied) {
		t.Fatalf("uncommissioned: %v", err)
	}
	var birth Tier1BirthScope
	birth.Scope.PoolID, birth.Scope.Host, birth.Scope.RepositoryID, birth.Scope.GroupID = pool, "a", repo, group
	spec := Tier1ActivationSpec{BirthScopes: []Tier1BirthScope{birth}, DirPreparationKeys: map[string]string{pool: strings.Repeat("a", 64)}}
	replace := func() error {
		return s.transaction(ctx, func(tx *sql.Tx) error { return s.replaceBrokerPolicyTx(ctx, tx, p, nil, true, &spec) })
	}
	if err := replace(); !errors.Is(err, ErrDenied) {
		t.Fatalf("host-wide: %v", err)
	}
	spec.ConcurrentDirPools = true
	spec.DirPreparationKeys[pool] = strings.Repeat("0", 64)
	if err := replace(); !errors.Is(err, ErrDenied) {
		t.Fatalf("unsigned: %v", err)
	}
	spec.DirPreparationKeys[pool] = strings.Repeat("b", 64)
	if err := replace(); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(sqliteBackupDir(t), "prepared.db")
	if err := s.BackupSQLite(ctx, backup); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(sqliteBackupDir(t), "restored.db")
	if err := RestoreSQLite(ctx, backup, restored); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenSQLite(restored, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	saved, err := reopened.BrokerPolicy(ctx)
	if err != nil || saved.Revision != 1 || saved.Repositories[0].Pools[0] != *target {
		t.Fatalf("restored %+v %v", saved, err)
	}
	if _, err := s.PauseRepositoryClaims(ctx, 1, repo, "stop claims"); err != nil {
		t.Fatal(err)
	}
	paused, err := s.BrokerPolicy(ctx)
	if err != nil || paused.Repositories[0].Pools[0].MinPrepared != 0 {
		t.Fatalf("paused %+v %v", paused, err)
	}
	if _, err := s.ResumeRepositoryClaims(ctx, 2, repo, "unsigned resume"); !errors.Is(err, ErrDenied) {
		t.Fatalf("resume widened policy: %v", err)
	}
}

func TestBrokerPreparedSummaryChargesAreNotNewDemand(t *testing.T) {
	size := Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
	cfg := Config{Global: size, Hosts: map[string]Host{"a": {Healthy: true, Mode: "enabled", Budget: size}}, Pools: map[string]Pool{"pool": {Budget: size, Hosts: []string{"a"}}}}
	snap := SQLiteSnapshot{Config: cfg, Ready: true}
	var b Tier1BirthScope
	b.Scope.PoolID, b.Scope.Host, b.SizeProfile, b.Resources = "pool", "a", "small", size
	spec := Tier1ActivationSpec{ConcurrentDirPools: true, BirthScopes: []Tier1BirthScope{b}, DirPreparationKeys: map[string]string{"pool": strings.Repeat("a", 64)}}
	pool := BrokerPoolPolicy{ID: "pool", MaxRunners: 1, MinPrepared: 1}
	groups, _ := indexGroups(BrokerPolicy{})
	shared := &sharedAdmission{groups: groups, repoLimits: map[string]int64{"repo": 1}, poolLimits: map[string]int64{"pool": 1}, runners: map[string]int64{}, pending: map[string]PendingBirthPool{"pool": {Host: "a", Repository: "repo", SizeProfile: "small", Resources: size}}}
	row := DirPreparation{}
	check := func(reason string, effective, confirmed, held int64) {
		t.Helper()
		v := preparationSummary(&snap, spec, shared, pool, row)
		if v.Reason != reason || v.Desired != pool.MinPrepared || v.Effective != effective || v.Confirmed != confirmed || v.Held != held || v.Size != size || v.EffectiveWarmIdle != 0 {
			t.Fatalf("want %s, got %+v", reason, v)
		}
	}
	check("awaiting_preparation", 1, 0, 0)
	snap.Allocated.Global = size
	check("global_cpu", 0, 0, 0)
	snap.Allocated.Hosts = map[string]Resources{"a": size}
	snap.Allocated.Pools = map[string]Resources{"pool": size}
	shared.recordRunners("pool", 1)
	check("lane_occupied", 0, 0, 0)
	row = DirPreparation{Pool: "pool", Host: "a", Profile: "small", Size: size, State: "preparing"}
	check("preparing", 1, 0, 1)
	row.State = "prepared"
	check("prepared", 1, 1, 0)
	snap.Ready = false
	check("evidence_unavailable", 0, 1, 0)
	snap.Ready = true
	for _, mode := range []string{"disabled", "draining"} {
		h := cfg.Hosts["a"]
		h.Mode = mode
		cfg.Hosts["a"] = h
		check(mode, 0, 1, 0)
	}
	pool.MinPrepared = 0
	check("target_zero", 0, 1, 0)
	row.State = "withdrawing"
	check("target_zero", 0, 0, 1)
	row.State = "unknown"
	check("unknown", 0, 0, 1)
}

func TestBrokerPreparedUnconfirmedOriginalBlocksUnlink(t *testing.T) {
	ctx := context.Background()
	const repo = "11111111-1111-4111-8111-111111111111"
	const pool = "22222222-2222-4222-8222-222222222222"
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	p := BrokerPolicy{Repositories: []BrokerRepositoryPolicy{{ID: repo, Weight: 1, Pools: []BrokerPoolPolicy{{ID: pool}}}}}
	if err := s.ReplaceBrokerPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := prepCatalog.check(tx, true); err != nil {
			return err
		}
		row := DirPreparation{ID: strings.Repeat("a", 64), Pool: pool, Repository: repo, Host: "a", PublicKey: strings.Repeat("b", 64), State: "preparing", RequestKey: strings.Repeat("c", 64), Size: Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}}
		seq, err := nativeAuditSequence(tx, "dir_preparation_preparing", row.ID, s.now())
		if err != nil {
			return err
		}
		row.Sequence = seq
		raw, err := json.Marshal(row)
		if err != nil {
			return err
		}
		_, err = tx.Exec("INSERT INTO dir_preparations(id,pool,request_key,state,seq,payload,digest) VALUES(?,?,?,?,?,?,?)", row.ID, pool, row.RequestKey, row.State, seq, raw, evidenceDigest(raw))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	life, err := s.ReadRepositoryLifecycle(ctx, repo)
	if err != nil || life.UnlinkReady || life.Preparations != 1 || life.UnusedGrants != 0 {
		t.Fatalf("unconfirmed preparation hidden: %+v %v", life, err)
	}
	if _, err := s.UnlinkRepository(ctx, 1, repo, "remove paused"); !errors.Is(err, ErrRepositoryUnlinkBlocked) {
		t.Fatalf("unlink: %v", err)
	}
	p.Revision = 1
	p.Repositories[0].Pools = []BrokerPoolPolicy{}
	if err := s.ReplaceBrokerPolicyForHandoff(ctx, p, ""); !errors.Is(err, ErrRepositoryUnlinkBlocked) {
		t.Fatalf("pool detachment: %v", err)
	}
}
