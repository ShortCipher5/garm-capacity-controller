package admission

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func retryFixture(t *testing.T, s *SQLiteStore, name string) *stockAttempt {
	t.Helper()
	r := placementRequest(name)
	epoch, e := s.CaptureStockRetryEpoch(context.Background(), r.Key)
	if e != nil {
		t.Fatal(e)
	}
	return &stockAttempt{epoch, stockRetryScope{StockRetryIdentity{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", strings.Repeat("f", 64), 123}, stockProviderOrigin{stockAuthority(), stockDigest()}, r}}
}
func refusedMarker(t *testing.T, s *SQLiteStore, a *stockAttempt) string {
	t.Helper()
	r := a.Scope.Placement
	_, e := s.waitStockGrant(context.Background(), r, a.Scope.Origin.Authority, a.Scope.Origin.CommandDigest, a, 0, time.Millisecond)
	var denied noRedeemableStockGrant
	if !errors.As(e, &denied) {
		t.Fatalf("no grant denial: %v", e)
	}
	var receipt StockNoDispatch
	if e = s.sealStockRefusal(context.Background(), a); !errors.As(e, &receipt) {
		t.Fatalf("no durable refusal: %v", e)
	}
	return receipt.Marker
}
func TestStockRetryFenceRestartLateCreateAndScope(t *testing.T) {
	ctx := context.Background()
	s := placementFixture(t)
	first := retryFixture(t, s, "runner-test")
	r := first.Scope.Placement
	a := first.Scope.Origin.Authority
	id := first.Scope.Identity
	m := refusedMarker(t, s, first)
	backup := filepath.Join(sqliteBackupDir(t), "retry.db")
	if e := s.BackupSQLite(ctx, backup); e != nil {
		t.Fatal(e)
	}
	reopened, e := OpenSQLite(s.path, Config{})
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if _, e = reopened.CaptureStockRetryEpoch(ctx, r.Key); !errors.Is(e, ErrStockRetryFence) {
		t.Fatal("new epoch before ACK", e)
	}
	if e = reopened.AcknowledgeStockRefusal(ctx, r.Key, a, id, m); e == nil {
		t.Fatal("consumed retry without capacity")
	}
	issueStockTestGrant(t, s, "reoffered")
	for _, tc := range []struct {
		a  StockProviderAuthority
		id StockRetryIdentity
		m  string
	}{
		{a, id, strings.Repeat("0", 64)}, {a, StockRetryIdentity{id.RowID, strings.Repeat("0", 64), id.AgentID}, m}, {a, StockRetryIdentity{"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", id.Source, id.AgentID}, m}, {a, StockRetryIdentity{id.RowID, id.Source, id.AgentID + 1}, m}, {StockProviderAuthority{a.Controller, a.PoolID, "other", a.ClientFingerprint}, id, m},
	} {
		if e = reopened.AcknowledgeStockRefusal(ctx, r.Key, tc.a, tc.id, tc.m); e == nil {
			t.Fatal("cross-scope or forged receipt was acknowledged")
		}
	}
	if _, e = s.AdmitPlacement(ctx, r); e == nil {
		t.Fatal("legacy writer crossed refusal")
	}
	// Concurrent verified Deletes get exactly one ACK, not two late replies.
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, st := range []*SQLiteStore{s, reopened} {
		wg.Add(1)
		go func() { defer wg.Done(); results <- st.AcknowledgeStockRefusal(ctx, r.Key, a, id, m) }()
	}
	wg.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatalf("got %d ACKs", success)
	}
	if _, e = s.admitPlacementAttempt(ctx, r, &first.Scope.Origin, first); !errors.Is(e, ErrStockRetryFence) {
		t.Fatal("late old create crossed ACK", e)
	}
	if _, e = s.AdmitStockProviderPlacement(ctx, r, a, stockDigest()); e == nil {
		t.Fatal("alternate stock writer crossed ACK")
	}
	second := retryFixture(t, reopened, r.Execution.Name)
	p, e := reopened.admitPlacementAttempt(ctx, r, &second.Scope.Origin, second)
	if e != nil || p.Replay {
		t.Fatal("successor grant", e)
	}
	if _, e = s.admitPlacementAttempt(ctx, r, &first.Scope.Origin, first); !errors.Is(e, ErrStockRetryFence) {
		t.Fatal("old create adopted newer plan", e)
	}
	if e = s.AcknowledgeStockRefusal(ctx, r.Key, a, id, m); e == nil {
		t.Fatal("stale cleanup acknowledged new reservation")
	}
	if got := sqliteSnapshot(t, s); len(got.Reservations) != 1 || got.Allocated.Global.Runners != 1 {
		t.Fatal("charge not retained exactly once")
	}
	if e = sqliteCheckStockRetries(ctx, s); e != nil {
		t.Fatal(e)
	}
}
func TestStockRetryCannotSealAfterAllocationOrOnPolicyError(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	first := retryFixture(t, s, "race")
	r := first.Scope.Placement
	issueStockTestGrant(t, s, "race")
	if _, e := s.admitPlacementAttempt(ctx, r, &first.Scope.Origin, first); e != nil {
		t.Fatal(e)
	}
	if e := s.sealStockRefusal(ctx, first); !errors.Is(e, ErrStockRetryFence) {
		t.Fatal("late refusal after dispatchable plan", e)
	}
	bad := retryFixture(t, s, "invalid")
	bad.Scope.Origin.Authority.PoolID = "other"
	_, e := s.AwaitObservedStockPlacement(ctx, bad.Scope.Placement, bad.Scope.Origin.Authority, bad.Scope.Origin.CommandDigest, bad.Epoch, bad.Scope.Identity)
	var receipt StockNoDispatch
	if e == nil || errors.As(e, &receipt) {
		t.Fatal("policy error became receipt")
	}
	var count int
	if e = s.db.QueryRow("SELECT count(*) FROM stock_retry_fences").Scan(&count); e != nil || count != 0 {
		t.Fatal("unexpected refusal", count, e)
	}
}
func TestStockRetryRenewsRefusalWithoutReusingOldMarker(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	first := retryFixture(t, s, "renew")
	r := first.Scope.Placement
	m1 := refusedMarker(t, s, first)
	issueStockTestGrant(t, s, "contended")
	id := first.Scope.Identity
	a := stockAuthority()
	if e := s.AcknowledgeStockRefusal(ctx, r.Key, a, id, m1); e != nil {
		t.Fatal(e)
	}
	// Capacity is not reserved by ACK: another exact placement can win the grant.
	if _, e := s.AdmitStockProviderPlacement(ctx, placementRequest("other"), a, stockDigest()); e != nil {
		t.Fatal(e)
	}
	second := retryFixture(t, s, "renew")
	m2 := refusedMarker(t, s, second)
	if m1 == m2 {
		t.Fatal("reused marker")
	}
	issueStockTestGrant(t, s, "newgrant")
	if e := s.AcknowledgeStockRefusal(ctx, r.Key, a, id, m1); !errors.Is(e, ErrStockRetryFence) {
		t.Fatal("stale marker", e)
	}
	if e := s.AcknowledgeStockRefusal(ctx, r.Key, a, id, m2); e != nil {
		t.Fatal(e)
	}
	if e := sqliteCheckStockRetries(ctx, s); e != nil {
		t.Fatal(e)
	}
}
func TestStockRetryDoesNotClassifyMissingOrLostState(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	first := retryFixture(t, s, "unknown")
	r := first.Scope.Placement
	if e := s.AcknowledgeStockRefusal(ctx, r.Key, stockAuthority(), first.Scope.Identity, strings.Repeat("0", 64)); e == nil {
		t.Fatal("acknowledged absent name")
	}
	if _, e := s.db.Exec("INSERT INTO audit(kind,request_key,recorded_at) VALUES('stock_no_dispatch_sealed',?,'untrusted')", r.Key); e != nil {
		t.Fatal(e)
	}
	if _, e := s.CaptureStockRetryEpoch(ctx, r.Key); !errors.Is(e, ErrStockRetryFence) {
		t.Fatal("reopened key with missing refusal", e)
	}
	if _, e := s.AdmitPlacement(ctx, r); !errors.Is(e, ErrStockRetryFence) {
		t.Fatal("adopted key with missing refusal", e)
	}
	if e := sqliteCheckStockRetries(ctx, s); !errors.Is(e, ErrStockRetryFence) {
		t.Fatal("backup accepted missing refusal", e)
	}
	// No physical grant or dispatch was made by those checks.
	if _, e := s.LookupExecutionPlan(ctx, r.Key); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal(e)
	}
}
