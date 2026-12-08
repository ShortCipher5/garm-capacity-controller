package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

const brokerGrantDowngradeSQL = nativeExecutionDowngradeSQL + `
DROP TRIGGER broker_batch_no_update;
DROP TRIGGER broker_grant_identity_immutable;
DROP TABLE broker_grant_archives;
DROP INDEX broker_grant_audit_kind;
DELETE FROM audit WHERE kind IN ('broker_grant_batch_archived','schema_migrated_v18');

DROP TRIGGER dispatch_current_accounting;
ALTER TABLE dispatches DROP COLUMN grant_accounting_version;
DROP TRIGGER reservation_current_accounting;
ALTER TABLE reservations DROP COLUMN accounting_version;
DROP TABLE broker_grants;
DROP TABLE broker_grant_batches;
DROP TABLE broker_grant_legacy_stock;
DELETE FROM audit WHERE kind IN ('broker_grants_issued','broker_grant_consumed','broker_grant_revoked','broker_grant_expired','schema_migrated_v17');
`

func issueStockTestGrant(t *testing.T, s *SQLiteStore, name string) BrokerGrant {
	t.Helper()
	ctx := context.Background()
	request := placementRequest(name)
	execution := request.Execution
	execution.Name = ""
	for _, host := range []string{"a", "b"} {
		state, e := s.ReadBrokerGrantState(ctx)
		if e != nil {
			t.Fatal(e)
		}
		binding, e := s.LookupHostBinding(ctx, host)
		if e != nil {
			t.Fatal(e)
		}
		hash := sha256.Sum256([]byte(name + host))
		batch := BrokerGrantBatch{ID: hex.EncodeToString(hash[:]), ExpectedSequence: state.Sequence, PolicyRevision: state.Policy.Revision, Grants: []BrokerGrantSpec{{Authority: stockAuthority(), Host: host, HostBindingSequence: binding.Sequence, Resources: request.Resources, Execution: execution, ExpiresAt: s.now().Add(time.Hour)}}}
		result, e := s.IssueBrokerGrants(ctx, batch)
		if e == nil {
			return result[0]
		}
	}
	t.Fatal("no grant capacity")
	return BrokerGrant{}
}

func TestBrokerGrantCountsAgainstEveryAdmissionAndRedeemsOnce(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	if _, e := s.AdmitStockProviderPlacement(ctx, placementRequest("missing"), stockAuthority(), stockDigest()); !errors.Is(e, ErrBrokerGrant) {
		t.Fatalf("ungranted: %v", e)
	}
	g := issueStockTestGrant(t, s, "one")
	state, e := s.ReadSnapshot(ctx)
	if e != nil || state.Allocated.Global.Runners != 1 {
		t.Fatalf("uncharged grant: %+v %v", state.Allocated, e)
	}
	ordinary, e := s.AdmitPlacement(ctx, placementRequest("ordinary"))
	if e != nil || ordinary.Request.Host == g.Spec.Host {
		t.Fatalf("ignored grant host: %+v %v", ordinary, e)
	}
	if _, e := s.Admit(ctx, Request{Key: "overflow", Pool: "app", Host: "a", Resources: placementRequest("x").Resources}); !errors.Is(e, ErrDenied) {
		t.Fatalf("legacy ignored grant: %v", e)
	}
	plan, e := s.AdmitStockProviderPlacement(ctx, placementRequest("actual"), stockAuthority(), stockDigest())
	if e != nil || plan.Request.Host != g.Spec.Host {
		t.Fatalf("redemption %+v %v", plan, e)
	}
	for i := 0; i < 2; i++ {
		retry, e := s.AdmitStockProviderPlacement(ctx, placementRequest("actual"), stockAuthority(), stockDigest())
		if e != nil || !retry.Replay || retry.Request != plan.Request {
			t.Fatalf("replay %+v %v", retry, e)
		}
	}
	state, e = s.ReadSnapshot(ctx)
	if e != nil || state.Allocated.Global.Runners != 2 {
		t.Fatalf("double count %+v %v", state.Allocated, e)
	}
	if e := s.RetireUnusedBrokerGrant(ctx, g.ID, false); !errors.Is(e, ErrBrokerGrant) {
		t.Fatalf("consumed grant revoked: %v", e)
	}
	if _, e := s.CancelUndispatched(ctx, plan.Request); e != nil {
		t.Fatal(e)
	}
	if _, e := s.AdmitStockProviderPlacement(ctx, placementRequest("actual"), stockAuthority(), stockDigest()); !errors.Is(e, ErrCancelled) {
		t.Fatalf("cancelled revived: %v", e)
	}
	if _, e := s.AdmitStockProviderPlacement(ctx, placementRequest("replacement"), stockAuthority(), stockDigest()); !errors.Is(e, ErrBrokerGrant) {
		t.Fatalf("consumed grant reused: %v", e)
	}
}
func TestBrokerGrantExpiryRetainsChargeUntilDurableRetirement(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	g := issueStockTestGrant(t, s, "expire")
	original := s.now
	s.now = func() time.Time { return g.Spec.ExpiresAt.Add(time.Second) }
	// Refresh freshness only through a real reconciliation fence.
	fence, e := s.BeginReconciliation(ctx)
	if e != nil {
		t.Fatal(e)
	}
	snap, e := s.ReadSnapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.CompleteReconciliation(ctx, fence, InventorySnapshot{Hosts: observations(snap.Config, s.now())}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AdmitStockProviderPlacement(ctx, placementRequest("late"), stockAuthority(), stockDigest()); !errors.Is(e, ErrBrokerGrant) {
		t.Fatalf("expired admitted: %v", e)
	}
	snap, e = s.ReadSnapshot(ctx)
	if e != nil || snap.Allocated.Global.Runners != 1 {
		t.Fatal("wall clock released capacity")
	}
	if e = s.RetireUnusedBrokerGrant(ctx, g.ID, true); e != nil {
		t.Fatal(e)
	}
	s.now = original
	if e = s.RetireUnusedBrokerGrant(ctx, g.ID, true); e != nil {
		t.Fatal("terminal replay must work after rollback", e)
	}
	var state string
	if e = s.db.QueryRow("SELECT state FROM broker_grants WHERE grant_id=?", g.ID).Scan(&state); e != nil || state != "expired" {
		t.Fatal("revived grant")
	}
}
func TestBrokerGrantEvidenceExpiryAtCommitRollsBack(t *testing.T) {
	s := placementFixture(t)
	ctx := t.Context()
	state, err := s.ReadBrokerGrantState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := s.LookupHostBinding(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	request := placementRequest("commit-boundary")
	execution := request.Execution
	execution.Name = ""
	now := s.now().Add(time.Millisecond)
	expires := now.Add(time.Second)
	batch := BrokerGrantBatch{
		ID: strings.Repeat("c", 64), ExpectedSequence: state.Sequence, PolicyRevision: state.Policy.Revision,
		Grants: []BrokerGrantSpec{{Authority: stockAuthority(), Host: "a", HostBindingSequence: binding.Sequence,
			Resources: request.Resources, Execution: execution, ExpiresAt: expires}},
	}
	batch.EvidenceNotBefore = &now
	s.now = func() time.Time { return now.Add(-time.Nanosecond) }
	if _, err := s.IssueBrokerGrants(ctx, batch); !errors.Is(err, ErrReconciliation) {
		t.Fatalf("issuance before evidence existed: %v", err)
	}
	ticks := 0
	s.now = func() time.Time {
		ticks++
		if ticks >= 3 {
			return expires
		}
		return now
	}
	if _, err := s.IssueBrokerGrants(ctx, batch); !errors.Is(err, ErrReconciliation) {
		t.Fatalf("issuance at evidence deadline: %v", err)
	}
	after, err := s.ReadBrokerGrantState(ctx)
	if err != nil || after.Sequence != state.Sequence || len(after.Grants) != 0 || after.Allocated.Global != (Resources{}) {
		t.Fatalf("failed issuance changed state: %+v %v", after, err)
	}
	s.now = func() time.Time { return now }
	if _, err := s.IssueBrokerGrants(ctx, batch); err != nil {
		t.Fatal(err)
	}
	ticks = 0
	s.now = func() time.Time {
		ticks++
		if ticks >= 2 {
			return expires
		}
		return now
	}
	if _, err := s.AdmitStockProviderPlacement(ctx, request, stockAuthority(), stockDigest()); !errors.Is(err, ErrReconciliation) {
		t.Fatalf("redemption at evidence deadline: %v", err)
	}
	snapshot, err := s.ReadSnapshot(ctx)
	if err != nil || len(snapshot.Reservations) != 0 || snapshot.Allocated.Global != request.Resources {
		t.Fatalf("failed redemption changed charge: %+v %v", snapshot, err)
	}
	s.now = func() time.Time { return now }
	if _, err := s.AdmitStockProviderPlacement(ctx, request, stockAuthority(), stockDigest()); err != nil {
		t.Fatalf("rollback did not preserve unused grant: %v", err)
	}
}

func TestBrokerGrantClockRollbackAcrossHandles(t *testing.T) {
	s := placementFixture(t)
	ctx := t.Context()
	now := s.now().Add(5 * time.Second)
	s.now = func() time.Time { return now }
	grant := issueStockTestGrant(t, s, "future")
	reopened, err := OpenSQLite(s.path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.now = func() time.Time { return grant.IssuedAt.Add(-time.Second) }
	request := placementRequest("clock-rollback")
	if _, err := reopened.AdmitStockProviderPlacement(ctx, request, stockAuthority(), stockDigest()); !errors.Is(err, ErrBrokerGrant) {
		t.Fatalf("grant visible before its issuance: %v", err)
	}
	snapshot, err := reopened.ReadSnapshot(ctx)
	if err != nil || len(snapshot.Reservations) != 0 || snapshot.Allocated.Global != grant.Spec.Resources {
		t.Fatalf("rollback changed charge: %+v %v", snapshot, err)
	}
	reopened.now = func() time.Time { return grant.IssuedAt }
	if _, err := reopened.AdmitStockProviderPlacement(ctx, request, stockAuthority(), stockDigest()); err != nil {
		t.Fatalf("grant unavailable at issuance: %v", err)
	}
}

func TestBrokerGrantExactBatchReplayAndStaleRevision(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	g := issueStockTestGrant(t, s, "batch")
	var raw string
	if e := s.db.QueryRow("SELECT payload FROM broker_grant_batches LIMIT 1").Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var b BrokerGrantBatch
	if e := json.Unmarshal([]byte(raw), &b); e != nil {
		t.Fatal(e)
	}
	firstReplay, e := s.IssueBrokerGrants(ctx, b)
	if e != nil || len(firstReplay) != 1 || !firstReplay[0].IssuedAt.Equal(g.IssuedAt) ||
		firstReplay[0].RedeemableAt(g.IssuedAt.Add(-time.Second)) || !firstReplay[0].RedeemableAt(g.IssuedAt) {
		t.Fatalf("retry lost original eligibility window: %+v %v", firstReplay, e)
	}
	if e := s.RetireUnusedBrokerGrant(ctx, g.ID, false); e != nil {
		t.Fatal(e)
	}
	replay, e := s.IssueBrokerGrants(ctx, b)
	if e != nil || len(replay) != 1 || replay[0].State != "revoked" {
		t.Fatalf("retry revived %+v %v", replay, e)
	}
	b.Grants[0].ExpiresAt = b.Grants[0].ExpiresAt.Add(time.Second)
	if _, e = s.IssueBrokerGrants(ctx, b); !errors.Is(e, ErrConflict) {
		t.Fatalf("batch identity changed %v", e)
	}
	b.ID = strings.Repeat("f", 64)
	if _, e = s.IssueBrokerGrants(ctx, b); !errors.Is(e, ErrBrokerConflict) {
		t.Fatalf("stale state accepted %v", e)
	}
}
func TestBrokerGrantConcurrentNamesConsumeOnlyOnce(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	issueStockTestGrant(t, s, "race")
	second, e := OpenSQLite(s.path, Config{})
	if e != nil {
		t.Fatal(e)
	}
	defer second.Close()
	var count atomic.Int32
	var wg sync.WaitGroup
	for i, store := range []*SQLiteStore{s, second} {
		wg.Add(1)
		go func(i int, store *SQLiteStore) {
			defer wg.Done()
			_, e := store.AdmitStockProviderPlacement(ctx, placementRequest(fmt.Sprintf("name%d", i)), stockAuthority(), stockDigest())
			if e == nil {
				count.Add(1)
			} else if !errors.Is(e, ErrBrokerGrant) {
				t.Errorf("unexpected %v", e)
			}
		}(i, store)
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatalf("admitted %d", count.Load())
	}
	state, e := s.ReadSnapshot(ctx)
	if e != nil || state.Allocated.Global.Runners != 1 || len(state.Reservations) != 1 {
		t.Fatalf("state %+v %v", state.Allocated, e)
	}
}
func TestBrokerGrantWrongProfileAndAuthorityCannotConsume(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	issueStockTestGrant(t, s, "profile")
	for _, change := range []func(*PlacementRequest, *StockProviderAuthority){func(r *PlacementRequest, _ *StockProviderAuthority) { r.Execution.Image = "other" }, func(r *PlacementRequest, _ *StockProviderAuthority) { r.Resources.RAM++ }, func(_ *PlacementRequest, a *StockProviderAuthority) { a.ProviderName = "other" }, func(_ *PlacementRequest, a *StockProviderAuthority) { a.ClientFingerprint = strings.Repeat("f", 64) }} {
		r := placementRequest("actual")
		a := stockAuthority()
		change(&r, &a)
		if _, e := s.AdmitStockProviderPlacement(ctx, r, a, stockDigest()); !errors.Is(e, ErrBrokerGrant) {
			t.Fatalf("mismatch: %v", e)
		}
	}
	state, e := s.ReadBrokerGrantState(ctx)
	if e != nil || state.Grants[0].State != "unused" {
		t.Fatal("mismatch consumed")
	}
}
func TestBrokerGrantOldWriterSQLAndVersionRollbackBlocked(t *testing.T) {
	s := placementFixture(t)
	plan, e := s.AdmitPlacement(context.Background(), placementRequest("reserved"))
	if e != nil {
		t.Fatal(e)
	}
	// Exact old-version INSERT shape on another open connection cannot skip grants.
	old, e := sql.Open("sqlite3", "file:"+s.path+"?_foreign_keys=true")
	if e != nil {
		t.Fatal(e)
	}
	defer old.Close()
	if _, e = old.Exec("INSERT INTO reservations(request_key,pool,host,cpu,ram,disk,runners,state,created_at) VALUES('old','app','a',1,1,0,1,'creating',?)", time.Now().UTC().Format(time.RFC3339Nano)); e == nil {
		t.Fatal("old writer inserted")
	}
	if _, e = old.Exec("INSERT INTO dispatches(reservation_key,permit_id,state,operation_id,resource_id,created_at,updated_at) VALUES(?,?,'intent','','',?,?)", plan.Request.Key, strings.Repeat("a", 64), time.Now().UTC().Format(time.RFC3339Nano), time.Now().UTC().Format(time.RFC3339Nano)); e == nil {
		t.Fatal("old dispatcher inserted")
	}
	if _, e = s.db.Exec("PRAGMA user_version=16"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Admit(context.Background(), Request{Key: "new", Pool: "app", Host: "a", Resources: placementRequest("x").Resources}); e == nil {
		t.Fatal("schema rollback accepted")
	}
	if _, e = s.db.Exec("PRAGMA user_version=27"); e != nil {
		t.Fatal(e)
	}
}

func TestBrokerGrantIssueRollbackAndMissingManifestFailClosed(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	g := issueStockTestGrant(t, s, "manifest")
	// Mutation is blocked normally. A corrupt/restored database missing a charge
	// must still fail reads and admission rather than treating capacity as free.
	if _, e := s.db.Exec("DELETE FROM broker_grants WHERE grant_id=?", g.ID); e == nil {
		t.Fatal("grant deleted")
	}
	if _, e := s.db.Exec("DROP TRIGGER broker_grant_no_delete; DELETE FROM broker_grants"); e != nil {
		t.Fatal(e)
	}
	if _, e := s.ReadSnapshot(ctx); !errors.Is(e, ErrBrokerGrant) {
		t.Fatalf("missing grant ignored: %v", e)
	}
	if _, e := s.AdmitPlacement(ctx, placementRequest("unrelated")); !errors.Is(e, ErrBrokerGrant) {
		t.Fatalf("corrupt history admitted: %v", e)
	}
}
func TestBrokerGrantBatchRollsBackCompletelyOnCapacityOrAuditFailure(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	seed := issueStockTestGrant(t, s, "seed")
	var raw string
	s.db.QueryRow("SELECT payload FROM broker_grant_batches LIMIT 1").Scan(&raw)
	var b BrokerGrantBatch
	json.Unmarshal([]byte(raw), &b)
	if e := s.RetireUnusedBrokerGrant(ctx, seed.ID, false); e != nil {
		t.Fatal(e)
	}
	state, e := s.ReadBrokerGrantState(ctx)
	if e != nil {
		t.Fatal(e)
	}
	b.ExpectedSequence = state.Sequence
	b.ID = strings.Repeat("e", 64)
	b.Grants = append(b.Grants, b.Grants[0])
	if _, e = s.IssueBrokerGrants(ctx, b); !errors.Is(e, ErrDenied) {
		t.Fatalf("overbooked batch %v", e)
	}
	state, e = s.ReadBrokerGrantState(ctx)
	if e != nil || len(state.Grants) != 1 {
		t.Fatalf("partial issuance %+v %v", state.Grants, e)
	}
	b.Grants = b.Grants[:1]
	b.ExpectedSequence = state.Sequence
	if _, e = s.db.Exec("CREATE TRIGGER fail_grant_audit BEFORE INSERT ON audit WHEN NEW.kind='broker_grants_issued' BEGIN SELECT RAISE(ABORT,'injected'); END"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.IssueBrokerGrants(ctx, b); e == nil {
		t.Fatal("audit failure ignored")
	}
	state, e = s.ReadBrokerGrantState(ctx)
	if e != nil || len(state.Grants) != 1 {
		t.Fatal("audit partial grant")
	}
}

func TestBrokerGrantMigrationKeepsHistoricalStockReplay(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	plan, _ := stockPlan(t, s, "legacy16")
	// Explicitly reconstruct actual schema16, not just its version number.
	if _, e := s.db.Exec(brokerGrantDowngradeSQL + "PRAGMA user_version=16"); e != nil {
		t.Fatal(e)
	}
	path := s.path
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	migrated, e := OpenSQLite(path, Config{})
	if e != nil {
		t.Fatal(e)
	}
	defer migrated.Close()
	state, e := migrated.ReadBrokerGrantState(ctx)
	if e != nil || state.Ready || len(state.Grants) != 0 || len(state.Reservations) != 1 {
		t.Fatalf("migration %+v %v", state, e)
	}
	replay, e := migrated.AdmitStockProviderPlacement(ctx, placementRequest("legacy16"), stockAuthority(), stockDigest())
	if e != nil || !replay.Replay || replay.Request != plan.Request {
		t.Fatalf("historical replay %+v %v", replay, e)
	}
	var markers int
	if e = migrated.db.QueryRow("SELECT count(*) FROM broker_grant_legacy_stock").Scan(&markers); e != nil || markers != 1 {
		t.Fatal("missing historical marker", e)
	}
}
func TestBrokerGrantCapacityViewIncludesUnusedCharges(t *testing.T) {
	s := placementFixture(t)
	issueStockTestGrant(t, s, "view")
	view, e := s.ReadCapacityStates(context.Background())
	if e != nil || !view.GrantsAvailable || view.Total.Runners != 1 || len(view.Rows) != 1 || view.Rows[0].State != "granted" {
		t.Fatalf("%+v %v", view, e)
	}
}

func TestBrokerGrantMissingBatchAndGrantsStillFailClosed(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	issueStockTestGrant(t, s, "lost-history")
	if _, e := s.db.Exec("DROP TRIGGER broker_grant_no_delete; DROP TRIGGER broker_batch_no_delete; DELETE FROM broker_grants; DELETE FROM broker_grant_batches"); e != nil {
		t.Fatal(e)
	}
	if _, e := s.ReadSnapshot(ctx); !errors.Is(e, ErrBrokerGrant) {
		t.Fatalf("missing manifest hidden %v", e)
	}
	if _, e := s.AdmitPlacement(ctx, placementRequest("new")); !errors.Is(e, ErrBrokerGrant) {
		t.Fatalf("missing history admitted %v", e)
	}
}
func TestBrokerGrantRejectsExhaustedReconciliationEpoch(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	g := issueStockTestGrant(t, s, "epoch")
	var raw string
	s.db.QueryRow("SELECT payload FROM broker_grant_batches LIMIT 1").Scan(&raw)
	var b BrokerGrantBatch
	json.Unmarshal([]byte(raw), &b)
	if e := s.RetireUnusedBrokerGrant(ctx, g.ID, false); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE metadata SET epoch=9223372036854775807"); e != nil {
		t.Fatal(e)
	}
	state, e := s.ReadBrokerGrantState(ctx)
	if e != nil {
		t.Fatal(e)
	}
	b.ID = strings.Repeat("b", 64)
	b.ExpectedSequence = state.Sequence
	if _, e = s.IssueBrokerGrants(ctx, b); !errors.Is(e, ErrReconciliation) {
		t.Fatalf("exhausted epoch granted %v", e)
	}
}

func TestBrokerGrantRevocationAndRedemptionSerializeAcrossHandles(t *testing.T) {
	for attempt := 0; attempt < 5; attempt++ {
		s := placementFixture(t)
		ctx := context.Background()
		g := issueStockTestGrant(t, s, fmt.Sprintf("race%d", attempt))
		other, e := OpenSQLite(s.path, Config{})
		if e != nil {
			t.Fatal(e)
		}
		begin := make(chan struct{})
		var issueErr, revokeErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-begin
			_, issueErr = s.AdmitStockProviderPlacement(ctx, placementRequest("actual"), stockAuthority(), stockDigest())
		}()
		go func() { defer wg.Done(); <-begin; revokeErr = other.RetireUnusedBrokerGrant(ctx, g.ID, false) }()
		close(begin)
		wg.Wait()
		other.Close()
		snapshot, e := s.ReadSnapshot(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if issueErr == nil {
			if !errors.Is(revokeErr, ErrBrokerGrant) || snapshot.Allocated.Global.Runners != 1 {
				t.Fatalf("consumed release %v %+v", revokeErr, snapshot.Allocated)
			}
		} else if revokeErr == nil {
			if !errors.Is(issueErr, ErrBrokerGrant) || snapshot.Allocated.Global.Runners != 0 {
				t.Fatalf("revoked admission %v %+v", issueErr, snapshot.Allocated)
			}
		} else {
			t.Fatalf("both failed %v %v", issueErr, revokeErr)
		}
	}
}

func TestBrokerGrantHistoryBoundRejectsBeforePoisoningLedger(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	g := issueStockTestGrant(t, s, "history-bound")
	if e := s.RetireUnusedBrokerGrant(ctx, g.ID, false); e != nil {
		t.Fatal(e)
	}
	var raw string
	s.db.QueryRow("SELECT payload FROM broker_grant_batches LIMIT 1").Scan(&raw)
	var b BrokerGrantBatch
	json.Unmarshal([]byte(raw), &b)
	state, e := s.ReadBrokerGrantState(ctx)
	if e != nil {
		t.Fatal(e)
	}
	b.ExpectedSequence = state.Sequence
	b.ID = strings.Repeat("d", 64)
	if _, e = s.issueBrokerGrants(ctx, b, 1); !errors.Is(e, ErrBrokerGrant) {
		t.Fatalf("exceeded bounded history %v", e)
	}
	after, e := s.ReadBrokerGrantState(ctx)
	if e != nil || len(after.Grants) != 1 || after.Sequence != state.Sequence {
		t.Fatalf("accepted request poisoned ledger: %+v %v", after, e)
	}
	// Real permanent history remains intact and replay still works at the bound.
	json.Unmarshal([]byte(raw), &b)
	if result, e := s.issueBrokerGrants(ctx, b, 1); e != nil || len(result) != 1 || result[0].State != "revoked" {
		t.Fatalf("bounded replay %+v %v", result, e)
	}
}

func TestBrokerGrantNamedGroupRunnerDiagnosticUsesSameRefusingTransaction(t *testing.T) {
	ctx := t.Context()
	f, req, observation, policies := poolProfileFixture(t)
	s := f.store
	state, err := s.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	config := state.Config
	budget := Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	config.Global = budget
	host := config.Hosts["a"]
	host.Budget = budget
	config.Hosts["a"] = host
	pool := config.Pools[profilePool]
	pool.Budget = budget
	config.Pools[profilePool] = pool
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE metadata SET config=? WHERE id=1", raw); err != nil {
		t.Fatal(err)
	}
	profile, err := s.RegisterBrokerPoolProfile(ctx, req, observation, policies)
	if err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, s, nil)
	group := ServerGroup{ID: "55555555-5555-4555-8555-555555555555", Name: "Isolated group", Hosts: []string{"a"},
		Repositories: []string{profileRepo}, Pools: []string{}, Limit: Resources{CPU: budget.CPU, RAM: budget.RAM, Runners: 1}}
	if err := s.ReplaceBrokerPolicy(ctx, BrokerPolicy{
		Repositories: []BrokerRepositoryPolicy{{ID: profileRepo, Weight: 1, MaxRunners: 4,
			Pools: []BrokerPoolPolicy{{ID: profilePool, MaxRunners: 4}}}},
		Groups: []ServerGroup{group},
	}); err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, s, nil)
	get := func() BrokerGrantState {
		t.Helper()
		v, err := s.ReadBrokerGrantState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	binding, err := s.LookupHostBinding(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	spec := BrokerGrantSpec{Authority: profile.Authority, Host: "a", HostBindingSequence: binding.Sequence,
		Resources: profile.Resources, Execution: profile.Execution, ExpiresAt: s.now().Add(time.Hour)}
	batch := func(id string) BrokerGrantBatch {
		v := get()
		now := s.now().UTC()
		return BrokerGrantBatch{ID: strings.Repeat(id, 64), ExpectedSequence: v.Sequence, PolicyRevision: v.Policy.Revision,
			EvidenceNotBefore: &now, Grants: []BrokerGrantSpec{spec}}
	}
	a := batch("a")
	issued, reason, err := s.IssueBrokerGrantsWithDiagnostic(ctx, a)
	if err != nil || reason != BrokerGrantNoDiagnostic || len(issued) != 1 {
		t.Fatalf("A did not occupy the slot: %v %v (%d grants)", err, reason, len(issued))
	}
	if replay, reason, err := s.IssueBrokerGrantsWithDiagnostic(ctx, a); err != nil || reason != BrokerGrantNoDiagnostic ||
		len(replay) != 1 || replay[0].ID != issued[0].ID {
		t.Fatalf("existing batch replay gained a refusal or charge: %v %v", err, reason)
	}
	b := batch("b")
	before := get()
	if grants, err := s.IssueBrokerGrants(ctx, b); err != ErrBrokerGrant || len(grants) != 0 {
		t.Fatalf("ordinary issuance wire-facing error changed: %v", err)
	}
	assertRefusal := func(candidate BrokerGrantBatch, expectedErr error, expected BrokerGrantIssuanceDiagnostic) {
		t.Helper()
		grants, observed, err := s.IssueBrokerGrantsWithDiagnostic(ctx, candidate)
		if err != expectedErr || observed != expected || len(grants) != 0 {
			t.Fatalf("wrong refusal: diagnostic %v want %v; err %v want %v; grants %d",
				observed, expected, err, expectedErr, len(grants))
		}
	}
	assertRefusal(b, ErrBrokerGrant, BrokerGrantNamedGroupRunnerLimit)
	grants, denialObservation, err := s.IssueBrokerGrantsWithDenialObservation(ctx, b)
	snapshot, observed := denialObservation.Snapshot()
	_, digest, digestErr := grantHash(b)
	if err != ErrBrokerGrant || len(grants) != 0 || !observed || digestErr != nil ||
		snapshot.CandidateBatchDigest != digest || snapshot.AuditSequence != before.Sequence ||
		snapshot.PolicyRevision != before.Policy.Revision || snapshot.GroupID != group.ID ||
		snapshot.RequestedRunners != 1 || snapshot.GroupRunnerLimit != 1 || snapshot.ChargedGroupRunners != 1 ||
		snapshot.ChargedGlobalRunners != 1 || snapshot.ChargedHostRunners != 1 || snapshot.ChargedPoolRunners != 1 ||
		snapshot.ObservedAt.IsZero() {
		t.Fatalf("wrong single-candidate refusal snapshot: %+v, %v", snapshot, err)
	}
	snapshot.ChargedGroupRunners = 99
	if again, _ := denialObservation.Snapshot(); again.ChargedGroupRunners != 1 {
		t.Fatal("changing the returned copy changed the retained observation")
	}
	stale := b
	stale.ExpectedSequence--
	assertRefusal(stale, ErrBrokerConflict, BrokerGrantNoDiagnostic)
	if grants, none, err := s.IssueBrokerGrantsWithDenialObservation(ctx, stale); err != ErrBrokerConflict || len(grants) != 0 {
		t.Fatalf("stale candidate returned the wrong refusal: %v", err)
	} else if snapshot, ok := none.Snapshot(); ok || snapshot != (BrokerGrantDenialSnapshot{}) {
		t.Fatal("stale candidate returned a populated observation")
	}
	foreign := batch("c")
	foreign.Grants[0].Authority.ClientFingerprint = strings.Repeat("e", 64)
	assertRefusal(foreign, ErrBrokerGrant, BrokerGrantNoDiagnostic)
	expired := batch("d")
	earlier := s.now().Add(-2 * time.Second)
	expired.EvidenceNotBefore = &earlier
	expired.Grants[0].ExpiresAt = earlier.Add(time.Second)
	assertRefusal(expired, ErrBrokerGrant, BrokerGrantNoDiagnostic)
	multiple := batch("e")
	multiple.Grants = append(multiple.Grants, spec)
	assertRefusal(multiple, ErrBrokerGrant, BrokerGrantNoDiagnostic)

	// These observations are valid at the transaction's opening read. If the
	// final diagnostic clock sees expiry, rollback or stale inventory, keep
	// the old ErrBrokerGrant but withhold positive capacity attribution.
	clock := s.now
	reference := clock()
	for _, tc := range []struct {
		name    string
		end     time.Time
		expires time.Time
	}{
		{"exact grant expiry", reference.Add(time.Second), reference.Add(time.Second)},
		{"clock rollback", reference.Add(-time.Nanosecond), spec.ExpiresAt},
		{"inventory expired", reference.Add(before.Config.MaxObservationAge + time.Nanosecond), spec.ExpiresAt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := b
			candidate.Grants = []BrokerGrantSpec{spec}
			candidate.Grants[0].ExpiresAt = tc.expires
			ticks := 0
			s.now = func() time.Time {
				ticks++
				if ticks == 1 {
					return reference
				}
				return tc.end
			}
			defer func() { s.now = clock }()
			grants, reason, err := s.IssueBrokerGrantsWithDiagnostic(ctx, candidate)
			if ticks != 2 || reason != BrokerGrantNoDiagnostic || err != ErrBrokerGrant || len(grants) != 0 {
				t.Fatalf("late clock failure got positive attribution or changed the old result: %v %v (%d reads)", err, reason, ticks)
			}
		})
	}

	var refusedBatches int
	err = s.db.QueryRowContext(ctx, "SELECT count(*) FROM broker_grant_batches WHERE batch_id<>?", a.ID).Scan(&refusedBatches)
	after := get()
	if err != nil || refusedBatches != 0 || after.Sequence != before.Sequence || len(after.Grants) != 1 ||
		after.Grants[0].ID != issued[0].ID || after.Allocated.Global != profile.Resources {
		t.Fatalf("refusal changed durable accounting, audit or manifest: %v", err)
	}

	changeLimits := func(cpu, runners int64) {
		t.Helper()
		policy, err := s.BrokerPolicy(ctx)
		if err != nil {
			t.Fatal(err)
		}
		policy.Groups[0].Limit.CPU = cpu
		policy.Groups[0].Limit.Runners = runners
		if err := s.ReplaceBrokerPolicy(ctx, policy); err != nil {
			t.Fatal(err)
		}
		reconcileSQLite(t, s, nil)
	}
	// Both CPU and runner count fail: the runner limit is not the sole cause.
	changeLimits(profile.Resources.CPU, 1)
	assertRefusal(batch("b"), ErrBrokerGrant, BrokerGrantNoDiagnostic)
	changeLimits(budget.CPU, 1)
	assertRefusal(batch("b"), ErrBrokerGrant, BrokerGrantNamedGroupRunnerLimit)
	// Changing only that last predicate admits the same grant with A still charged.
	changeLimits(budget.CPU, 2)
	more, denialObservation, err := s.IssueBrokerGrantsWithDenialObservation(ctx, batch("b"))
	if snapshot, ok := denialObservation.Snapshot(); err != nil || ok || snapshot != (BrokerGrantDenialSnapshot{}) ||
		len(more) != 1 || get().Allocated.Global.Runners != 2 {
		t.Fatalf("only the named count limit should have blocked B: %v (%d grants)", err, len(more))
	}
}

// An offline acceptance caller names the original allocation it believes
// occupies a shared group's runner slot. That identity has to be resolved
// inside the very transaction that refuses the next candidate, from the same
// reservation and inventory rows and with the same accounting rules the cap
// decision used - never by runner name, never backwards from the aggregate
// count, never in a second read. A wrong or released identity, or an occupancy
// the accounting cannot attribute to that one reservation, omits the evidence
// while leaving the refusal itself untouched. This proves ledger occupancy
// only: no physical Incus identity, no incarnation and no retirement.
func TestOfflineSharedCapDenialBindsExactChargedRunner(t *testing.T) {
	ctx := t.Context()
	f, req, observation, policies := poolProfileFixture(t)
	s := f.store
	state, err := s.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	config := state.Config
	budget := Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	config.Global = budget
	host := config.Hosts["a"]
	host.Budget = budget
	config.Hosts["a"] = host
	pool := config.Pools[profilePool]
	pool.Budget = budget
	config.Pools[profilePool] = pool
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE metadata SET config=? WHERE id=1", raw); err != nil {
		t.Fatal(err)
	}
	profile, err := s.RegisterBrokerPoolProfile(ctx, req, observation, policies)
	if err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, s, nil)
	group := ServerGroup{ID: "55555555-5555-4555-8555-555555555555", Name: "Isolated group", Hosts: []string{"a"},
		Repositories: []string{profileRepo}, Pools: []string{}, Limit: Resources{CPU: budget.CPU, RAM: budget.RAM, Runners: 1}}
	if err := s.ReplaceBrokerPolicy(ctx, BrokerPolicy{
		Repositories: []BrokerRepositoryPolicy{{ID: profileRepo, Weight: 1, MaxRunners: 4,
			Pools: []BrokerPoolPolicy{{ID: profilePool, MaxRunners: 4}}}},
		Groups: []ServerGroup{group},
	}); err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, s, nil)
	binding, err := s.LookupHostBinding(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}

	// A occupies the group's single runner slot as an ordinary ledger
	// reservation charged by the normal admission path. It is not a grant and
	// its identity is the immutable request key the ledger already stores.
	aKey := strings.Repeat("a", 64)
	if _, err := s.Admit(ctx, Request{Key: aKey, Pool: profilePool, Host: "a", Resources: profile.Resources}); err != nil {
		t.Fatalf("A did not reserve the shared slot: %v", err)
	}
	spec := BrokerGrantSpec{Authority: profile.Authority, Host: "a", HostBindingSequence: binding.Sequence,
		Resources: profile.Resources, Execution: profile.Execution, ExpiresAt: s.now().Add(time.Hour)}
	get := func() BrokerGrantState {
		t.Helper()
		v, err := s.ReadBrokerGrantState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	batch := func(id string) BrokerGrantBatch {
		v := get()
		now := s.now().UTC()
		return BrokerGrantBatch{ID: strings.Repeat(id, 64), ExpectedSequence: v.Sequence, PolicyRevision: v.Policy.Revision,
			EvidenceNotBefore: &now, Grants: []BrokerGrantSpec{spec}}
	}
	// Every candidate below is refused by exactly the group's runner limit.
	// Only the bound evidence is allowed to differ between them.
	refuse := func(id, expected string, wantCharged int64) (BrokerGrantDenialObservation, BrokerGrantDenialSnapshot) {
		t.Helper()
		grants, denial, err := s.IssueBrokerGrantsWithBoundDenialObservation(ctx, batch(id), expected)
		snapshot, ok := denial.Snapshot()
		if err != ErrBrokerGrant || len(grants) != 0 || !ok {
			t.Fatalf("expected the ordinary single-candidate refusal for %q: err %v grants %d snapshot %v", expected, err, len(grants), ok)
		}
		if snapshot.CandidateBatchDigest == "" || snapshot.PolicyRevision != get().Policy.Revision ||
			snapshot.GroupID != group.ID || snapshot.RequestedRunners != 1 || snapshot.GroupRunnerLimit != 1 ||
			snapshot.ChargedGroupRunners != wantCharged || snapshot.ChargedGlobalRunners != wantCharged ||
			snapshot.ChargedHostRunners != wantCharged || snapshot.ChargedPoolRunners != wantCharged ||
			snapshot.ObservedAt.IsZero() {
			t.Fatalf("refusal snapshot changed for %q: %+v", expected, snapshot)
		}
		return denial, snapshot
	}
	// The refusal decision itself: everything except the candidate's own
	// digest and the observation clock.
	decision := func(v BrokerGrantDenialSnapshot) BrokerGrantDenialSnapshot {
		v.CandidateBatchDigest = ""
		v.ObservedAt = time.Time{}
		return v
	}

	// A well-formed key that resolves to no reservation at all. This fixture
	// cannot express a resolvable out-of-group key: the observed profile
	// domains cover only host "a" and indexGroups partitions hosts and pools,
	// so any reservation Admit accepts already maps into this group. A
	// resolvable but foreign identity is therefore rejected earlier, and an
	// unresolvable one must simply bind nothing.
	wrong := strings.Repeat("b", 64)
	wrongDenial, wrongSnap := refuse("b", wrong, 1)
	if charged, ok := wrongDenial.ChargedRunner(); ok || charged != (BrokerGrantDenialChargedRunner{}) {
		t.Fatalf("an unresolvable key gained bound evidence: %+v", charged)
	}

	t.Run("exact expiry with an otherwise attributable charge", func(t *testing.T) {
		candidate := batch("3")
		clock := s.now
		reference := clock()
		candidate.Grants[0].ExpiresAt = reference.Add(time.Second)
		ticks := 0
		s.now = func() time.Time {
			ticks++
			if ticks == 1 {
				return reference
			}
			return candidate.Grants[0].ExpiresAt
		}
		defer func() { s.now = clock }()

		grants, denial, err := s.IssueBrokerGrantsWithBoundDenialObservation(ctx, candidate, aKey)
		_, observed := denial.Snapshot()
		_, bound := denial.ChargedRunner()
		if ticks != 2 || err != ErrBrokerGrant || len(grants) != 0 || observed || bound {
			t.Fatalf("final expiry changed refusal or produced attribution: %v (%d grants, %d clock reads)", err, len(grants), ticks)
		}
	})

	rightDenial, rightSnap := refuse("c", aKey, 1)
	charged, bound := rightDenial.ChargedRunner()
	if !bound {
		t.Fatal("the exact charged runner was not bound to the refusing transaction")
	}
	if charged.RequestKey != aKey || charged.GroupID != group.ID || charged.Host != "a" || charged.Pool != profilePool ||
		charged.ChargedRunners != 1 || charged.GroupRunners != 1 {
		t.Fatalf("wrong bound runner: %+v", charged)
	}
	if !charged.ObservedAt.Equal(rightSnap.ObservedAt) {
		t.Fatalf("bound evidence carries another transaction's clock: %v vs %v", charged.ObservedAt, rightSnap.ObservedAt)
	}
	// Binding the identity changes nothing about the refusal itself.
	if decision(wrongSnap) != decision(rightSnap) {
		t.Fatalf("the identity check changed the refusal snapshot: %+v vs %+v", wrongSnap, rightSnap)
	}
	// Returned evidence is a detached copy.
	charged.RequestKey = strings.Repeat("z", 64)
	if again, ok := rightDenial.ChargedRunner(); !ok || again.RequestKey != aKey {
		t.Fatalf("changing the returned copy changed the retained evidence: %+v", again)
	}
	// The pre-existing entry point keeps its contract: it never invents the
	// bound evidence, even for an identity that would resolve.
	if _, denial, err := s.IssueBrokerGrantsWithDenialObservation(ctx, batch("d")); err != ErrBrokerGrant {
		t.Fatalf("existing entry point changed its refusal: %v", err)
	} else if _, ok := denial.ChargedRunner(); ok {
		t.Fatal("the existing denial-observation entry point gained bound evidence")
	}
	// A plain issuance call still reports the same wire-facing error.
	if grants, err := s.IssueBrokerGrants(ctx, batch("e")); err != ErrBrokerGrant || len(grants) != 0 {
		t.Fatalf("ordinary issuance changed: %v (%d grants)", err, len(grants))
	}

	// Retire A's identity with the immutable release tombstone, then occupy
	// the slot again with a successor so the refusal survives. The released
	// key must bind nothing while the successor is a positive control.
	if _, err := s.db.ExecContext(ctx, `INSERT INTO releases(request_key,pool,host,cpu,ram,disk,runners,absence_digest,record,released_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		aKey, profilePool, "a", profile.Resources.CPU, profile.Resources.RAM, profile.Resources.Disk, 1,
		strings.Repeat("d", 64), []byte("{}"), s.now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	successor := strings.Repeat("e", 64)
	if _, err := s.Admit(ctx, Request{Key: successor, Pool: profilePool, Host: "a", Resources: profile.Resources}); err != nil {
		t.Fatalf("successor did not take the slot: %v", err)
	}
	releasedDenial, releasedSnap := refuse("f", aKey, 1)
	if charged, ok := releasedDenial.ChargedRunner(); ok || charged != (BrokerGrantDenialChargedRunner{}) {
		t.Fatalf("a released key gained bound evidence: %+v", charged)
	}
	successorDenial, successorSnap := refuse("1", successor, 1)
	successorCharged, ok := successorDenial.ChargedRunner()
	if !ok || successorCharged.RequestKey != successor || successorCharged.GroupID != group.ID ||
		successorCharged.ChargedRunners != 1 || successorCharged.GroupRunners != 1 {
		t.Fatalf("successor control did not bind: %+v (%v)", successorCharged, ok)
	}
	if decision(releasedSnap) != decision(successorSnap) {
		t.Fatalf("the released-key check changed the refusal snapshot: %+v vs %+v", releasedSnap, successorSnap)
	}

	// A second, unattributable runner charge in the same group makes the
	// occupied count larger than any single reservation, so the ledger cannot
	// claim this identity explains the slot. The refusal itself is unchanged.
	orphan := InventoryResource{ID: strings.Repeat("9", 64), Host: "a", Pool: profilePool,
		Resources: Resources{CPU: 500, RAM: 512, Disk: 0, Runners: 1}, State: "idle"}
	reconcileSQLite(t, s, []InventoryResource{orphan})
	crowdedDenial, crowdedSnap := refuse("2", successor, 2)
	if charged, ok := crowdedDenial.ChargedRunner(); ok || charged != (BrokerGrantDenialChargedRunner{}) {
		t.Fatalf("a second charge still bound evidence: %+v", charged)
	}
	if crowdedSnap.ChargedGroupRunners != 2 {
		t.Fatalf("the second charge was not counted by the cap decision: %+v", crowdedSnap)
	}
}

func TestObserveOfflineRunnerCapChecksExactAWithoutMutation(t *testing.T) {
	ctx := t.Context()
	f, req, observation, policies := poolProfileFixture(t)
	s := f.store
	state, err := s.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	config := state.Config
	budget := Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	config.Global = budget
	host := config.Hosts["a"]
	host.Budget = budget
	config.Hosts["a"] = host
	pool := config.Pools[profilePool]
	pool.Budget = budget
	config.Pools[profilePool] = pool
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE metadata SET config=? WHERE id=1", raw); err != nil {
		t.Fatal(err)
	}
	profile, err := s.RegisterBrokerPoolProfile(ctx, req, observation, policies)
	if err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, s, nil)
	group := ServerGroup{ID: "55555555-5555-4555-8555-555555555555", Name: "Isolated group", Hosts: []string{"a"},
		Repositories: []string{profileRepo}, Pools: []string{}, Limit: Resources{CPU: budget.CPU, RAM: budget.RAM, Runners: 1}}
	if err := s.ReplaceBrokerPolicy(ctx, BrokerPolicy{
		Repositories: []BrokerRepositoryPolicy{{ID: profileRepo, Weight: 1, MaxRunners: 4,
			Pools: []BrokerPoolPolicy{{ID: profilePool, MaxRunners: 4}}}},
		Groups: []ServerGroup{group},
	}); err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, s, nil)
	binding, err := s.LookupHostBinding(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	const runnerA = "readonly-cap-runner-a"
	aKey := evidenceDigest([]byte(strings.Join([]string{profile.Authority.Controller, profilePool, runnerA}, "\x00")))
	spec := BrokerGrantSpec{Authority: profile.Authority, Host: "a", HostBindingSequence: binding.Sequence,
		Resources: profile.Resources, Execution: profile.Execution, ExpiresAt: s.now().Add(time.Hour)}
	read := func() BrokerGrantState {
		t.Helper()
		out, err := s.ReadBrokerGrantState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	candidate := func() OfflineRunnerCapCandidate {
		v := read()
		return OfflineRunnerCapCandidate{Spec: spec, ExpectedAuditSequence: v.Sequence,
			ExpectedPolicyRevision: v.Policy.Revision, EvidenceNotBefore: s.now().UTC(), HeldRequestKey: aKey}
	}
	batchCount := func() int {
		t.Helper()
		var n int
		if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM broker_grant_batches").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	noMutation := func(before BrokerGrantState, beforeBatches int) {
		t.Helper()
		if after := read(); !reflect.DeepEqual(before, after) || batchCount() != beforeBatches {
			t.Fatal("read-only candidate check changed the coherent ledger or batch history")
		}
	}
	expect := func(input OfflineRunnerCapCandidate, wantErr error) {
		t.Helper()
		before, beforeBatches := read(), batchCount()
		got, err := s.ObserveOfflineRunnerCap(ctx, input)
		if err != wantErr {
			t.Fatalf("unexpected observation result: %+v, %v; want %v", got, err, wantErr)
		}
		if wantErr == nil {
			_, digest, err := grantHash(input)
			if err != nil || got.CandidateDigest != digest || got.AuditSequence != input.ExpectedAuditSequence ||
				got.PolicyRevision != input.ExpectedPolicyRevision || got.GroupID != group.ID ||
				got.Limit != 1 || got.HeldRequestKey != input.HeldRequestKey || got.ObservedAt.IsZero() {
				t.Fatalf("observation failed to bind the exact offline inputs: %+v, %v", got, err)
			}
		} else if got != (OfflineRunnerCapObservation{}) {
			t.Fatalf("failed check produced an observation: %+v", got)
		}
		noMutation(before, beforeBatches)
	}

	// The same candidate can fit before A's normal ledger admission. The
	// observational API must never grant it or invent a reservation.
	expect(candidate(), ErrBrokerGrant)
	pendingInput := candidate()
	pending, err := s.IssueBrokerGrants(ctx, BrokerGrantBatch{ID: strings.Repeat("d", 64),
		ExpectedSequence: pendingInput.ExpectedAuditSequence, PolicyRevision: pendingInput.ExpectedPolicyRevision,
		EvidenceNotBefore: &pendingInput.EvidenceNotBefore, Grants: []BrokerGrantSpec{pendingInput.Spec}})
	if err != nil || len(pending) != 1 || pending[0].State != "unused" {
		t.Fatal("could not create unrelated pending fixture grant", pending, err)
	}
	if pendingState := read(); pendingState.Allocated.Global.Runners != 1 || len(pendingState.Reservations) != 0 {
		t.Fatal("a pending grant must charge the group without a reservation")
	}
	expect(candidate(), ErrBrokerGrant)
	pendingAsA := candidate()
	pendingAsA.HeldRequestKey = pending[0].ID
	expect(pendingAsA, ErrBrokerGrant)
	if err := s.RetireUnusedBrokerGrant(ctx, pending[0].ID, false); err != nil {
		t.Fatal(err)
	}
	hold := Request{Key: aKey, Pool: profilePool, Host: "a", Resources: profile.Resources}
	if _, err := s.Admit(ctx, hold); err != nil {
		t.Fatal("ordinary ledger admission failed to charge A", err)
	}
	expect(candidate(), nil)
	staleSequence := candidate()
	staleSequence.ExpectedAuditSequence--
	expect(staleSequence, ErrBrokerConflict)
	wrongPolicy := candidate()
	wrongPolicy.ExpectedPolicyRevision++
	expect(wrongPolicy, ErrBrokerConflict)
	unknownA := candidate()
	unknownA.HeldRequestKey = strings.Repeat("b", 64)
	expect(unknownA, ErrBrokerGrant)
	unqualified := candidate()
	unqualified.Spec.Authority.ClientFingerprint = strings.Repeat("e", 64)
	expect(unqualified, ErrBrokerGrant)

	clock := s.now
	beforeClock, beforeClockBatches := read(), batchCount()
	for _, tc := range []struct {
		name string
		last func(time.Time) time.Time
	}{
		{"at expiry", func(start time.Time) time.Time { return start.Add(time.Second) }},
		{"clock regression", func(start time.Time) time.Time { return start.Add(-time.Nanosecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := candidate()
			start := clock()
			input.Spec.ExpiresAt = start.Add(time.Second)
			ticks := 0
			s.now = func() time.Time {
				ticks++
				if ticks == 1 {
					return start
				}
				return tc.last(start)
			}
			defer func() { s.now = clock }()
			got, err := s.ObserveOfflineRunnerCap(ctx, input)
			if err != ErrBrokerGrant || got != (OfflineRunnerCapObservation{}) || ticks != 2 {
				t.Fatalf("late sample produced an observation: %+v, %v (%d reads)", got, err, ticks)
			}
		})
	}
	noMutation(beforeClock, beforeClockBatches)

	// Keep the count failure but introduce another group failure.
	policy, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	policy.Groups[0].Limit.CPU = profile.Resources.CPU
	if err := s.ReplaceBrokerPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, s, nil)
	expect(candidate(), ErrBrokerGrant)
	policy, err = s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	policy.Groups[0].Limit.CPU = budget.CPU
	if err := s.ReplaceBrokerPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, s, nil)

	retireOfflineCapFixtureA(t, s, hold, profile.Authority.Controller, runnerA, binding)
	successor := hold
	successor.Key = strings.Repeat("f", 64)
	if _, err := s.Admit(ctx, successor); err != nil {
		t.Fatal("ordinary successor admission failed", err)
	}
	afterRetirement := read()
	if !afterRetirement.Released[aKey] || afterRetirement.Allocated.Global.Runners != 1 {
		t.Fatal("turnover fixture did not leave exactly the successor charged")
	}
	expect(candidate(), ErrBrokerGrant)
	exactSuccessor := candidate()
	exactSuccessor.HeldRequestKey = successor.Key
	expect(exactSuccessor, nil)
}

// Offline source fixtures model the independently observed incarnation and
// teardown only. Real reconciliation, ledger retirement and tombstone
// accounting run unchanged; the test inserts no reservations or release rows.
func retireOfflineCapFixtureA(t *testing.T, s *SQLiteStore, hold Request, controller, name string, binding HostBinding) {
	t.Helper()
	registerSlotReuseFixtureSource(t)
	ctx := t.Context()
	identity := slotReuseFixtureEvidence(hold, 0, s.now()).Identity
	identity.Controller, identity.Route = controller, binding.OriginFingerprint
	identity.Daemon, identity.Project = binding.ServerKeyFingerprint, binding.ScopeFingerprint
	identity.ResourceID = slotReuseResourceID(identity)
	observe := func(state string) Fence {
		t.Helper()
		fence, err := s.BeginReconciliation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		at := s.now()
		row := InventoryResource{ID: identity.ResourceID, Host: hold.Host, Pool: hold.Pool,
			ReservationKey: hold.Key, Resources: hold.Resources, State: state,
			listed: incusapi.ListedInstanceObservation{
				StartedAt: at, CompletedAt: at, FenceDigest: sha256.Sum256([]byte(fence.Nonce)),
				Subject: incusapi.InstanceIdentitySubject{BackendKeyFingerprint: identity.Daemon,
					ScopeFingerprint: identity.Project, OriginFingerprint: identity.Route,
					ServerName: binding.ServerName, ServerVersion: binding.ServerVersion,
					UUID: identity.Instance, Generation: identity.Generation, ControllerID: identity.Controller,
					Name: name, Project: "default", PoolID: hold.Pool, ReservationKey: hold.Key,
					CPUMillis: hold.Resources.CPU, RAMMiB: hold.Resources.RAM, CreatedAt: time.Unix(1, 0).UTC()},
			}}
		config := sqliteSnapshot(t, s).Config
		if err := s.CompleteReconciliation(ctx, fence, InventorySnapshot{Hosts: observations(config, at), Resources: []InventoryResource{row}}); err != nil {
			t.Fatal(err)
		}
		return fence
	}
	observe("idle")
	if _, err := s.MarkDeleting(ctx, hold); err != nil {
		t.Fatal(err)
	}
	fence := observe("deleting")
	evidence := slotReuseFixtureEvidence(hold, fence.Epoch, s.now())
	identity.Epoch, identity.ObservedAt = fence.Epoch, evidence.Identity.ObservedAt
	evidence.Identity = identity
	digest := slotReuseIdentityDigest(identity)
	evidence.Settlement.IdentityDigest = digest
	evidence.Teardown.IdentityDigest = digest
	evidence.Fence.IdentityDigest = digest
	released, err := s.ReleaseRetiredSlot(ctx, hold, evidence)
	if err != nil || released.Replay || released.Request != hold || released.EvidenceDigest == "" {
		t.Fatal("fixture failed to establish its real one-time tombstone", released, err)
	}
}
