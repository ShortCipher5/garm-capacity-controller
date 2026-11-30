package admission

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func waitForStockWaiters(t *testing.T, s *SQLiteStore, want int32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for s.stockWaiters.Load() != want {
		if time.Now().After(deadline) {
			t.Fatalf("waiters=%d want=%d", s.stockWaiters.Load(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestStockGrantWaitCancellationAndLimitDoNotReserve(t *testing.T) {
	s := placementFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, maxStockWaiters)
	for i := 0; i < maxStockWaiters; i++ {
		go func(i int) {
			_, err := s.AwaitStockProviderPlacement(ctx, placementRequest(fmt.Sprintf("runner-%d", i)), stockAuthority(), stockDigest())
			done <- err
		}(i)
	}
	waitForStockWaiters(t, s, maxStockWaiters)
	if _, err := s.AwaitStockProviderPlacement(ctx, placementRequest("overflow"), stockAuthority(), stockDigest()); !errors.Is(err, ErrBrokerGrant) {
		t.Fatalf("overflow: %v", err)
	}
	cancel()
	for i := 0; i < maxStockWaiters; i++ {
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled waiter: %v", err)
		}
	}
	if n := s.stockWaiters.Load(); n != 0 {
		t.Fatalf("leaked %d waiters", n)
	}
	if v := sqliteSnapshot(t, s); len(v.Reservations) != 0 || v.Allocated.Global.Runners != 0 {
		t.Fatal("cancel/overflow changed charges")
	}
}

func TestStockGrantWaitTwoContendersOneGrant(t *testing.T) {
	s := placementFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 2)
	for _, name := range []string{"runner-a", "runner-b"} {
		go func(name string) {
			_, e := s.awaitStockProviderPlacement(ctx, placementRequest(name), stockAuthority(), stockDigest(), 2*time.Second, 10*time.Millisecond)
			done <- e
		}(name)
	}
	waitForStockWaiters(t, s, 2)
	issueStockTestGrant(t, s, "concurrent")
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("winner: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no grant winner")
	}
	if e := <-done; !errors.Is(e, ErrBrokerGrant) {
		t.Fatalf("second contender should time out without a grant: %v", e)
	}
	if v := sqliteSnapshot(t, s); len(v.Reservations) != 1 || v.Allocated.Global.Runners != 1 {
		t.Fatal("one grant did not yield exactly one charge")
	}
}

func TestStockWaitNoGrantTimeoutAndPolicyError(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	r := placementRequest("timeout")
	before, e := s.ReadBrokerGrantState(ctx)
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.awaitStockProviderPlacement(ctx, r, stockAuthority(), stockDigest(), 35*time.Millisecond, 5*time.Millisecond)
	if !errors.Is(e, ErrBrokerGrant) {
		t.Fatalf("timeout: %v", e)
	}
	after, e := s.ReadBrokerGrantState(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if after.Sequence != before.Sequence+1 {
		t.Fatal("a polling tick wrote additional denial events")
	}
	bad := stockAuthority()
	bad.PoolID = "wrong"
	if _, e = s.AwaitStockProviderPlacement(ctx, r, bad, stockDigest()); !errors.Is(e, ErrStockProviderOrigin) {
		t.Fatalf("invalid origin: %v", e)
	}
	if v := sqliteSnapshot(t, s); len(v.Reservations) != 0 || v.Allocated.Global.Runners != 0 {
		t.Fatal("refusal changed charges")
	}
}
