package incussetup

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func verifiedBridgeGateFixture(t *testing.T) (VerifiedBridgeDependencyInput, VerifiedBridgeBinding, string) {
	t.Helper()
	b := verifiedBridgeBinding(t)
	raw, digest := verifiedBridgeDocument(t, nil)
	in, err := DecodeVerifiedBridgeDependencyInput(raw, digest, b.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := FreezeVerifiedBridgeDependencyPlan(in, b, b.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	return in, b, plan.ReviewDigest()
}

func TestBridgeDependencyGateRunsExactTransactionOnce(t *testing.T) {
	in, b, approved := verifiedBridgeGateFixture(t)
	gate, err := OpenBridgeDependencyGate(in, b, approved, b.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	tx := gate.Transaction()
	if tx.TargetID != b.TargetID || tx.Package.Name != "dnsmasq-base" ||
		tx.Package.Version != "2.91-1+deb13u2" || tx.Package.SHA256 != strings.Repeat("4", 64) {
		t.Fatalf("unexpected exact transaction: %+v", tx)
	}
	var rechecked, executed int
	recheck := func(ctx context.Context, plan BridgeDependencyPlan) error {
		rechecked++
		if plan.ReviewDigest() != approved {
			t.Fatal("recheck saw a different review")
		}
		return nil
	}
	exec := func(ctx context.Context, got BridgeDependencyTransaction) error {
		executed++
		if got != tx {
			t.Fatalf("executor saw a different transaction: %+v", got)
		}
		return nil
	}
	if err := gate.Run(context.Background(), recheck, exec, b.ObservedAt.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if rechecked != 1 || executed != 1 {
		t.Fatalf("unexpected gate calls: %d %d", rechecked, executed)
	}
	if err := gate.Run(context.Background(), recheck, exec, b.ObservedAt.Add(time.Minute)); !errors.Is(err, ErrBridgeDependencyGate) {
		t.Fatal("a completed gate must not run twice")
	}
	if rechecked != 1 || executed != 1 {
		t.Fatal("a repeated run reached the host again")
	}
}

func TestBridgeDependencyGateRefusesUnapprovedOrStaleReview(t *testing.T) {
	in, b, approved := verifiedBridgeGateFixture(t)
	for name, tc := range map[string]struct {
		digest string
		now    time.Time
	}{
		"unapproved digest":  {strings.Repeat("9", 64), b.ObservedAt},
		"malformed approval": {"not-a-digest", b.ObservedAt},
		"stale approval":     {approved, b.ExpiresAt},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := OpenBridgeDependencyGate(in, b, tc.digest, tc.now); !errors.Is(err, ErrBridgeDependencyGate) {
				t.Fatalf("opened an unapproved gate: %v", err)
			}
		})
	}
	changed := b
	changed.ObservationNonce = strings.Repeat("e", 64)
	if _, err := OpenBridgeDependencyGate(in, changed, approved, b.ObservedAt); !errors.Is(err, ErrBridgeDependencyGate) {
		t.Fatal("opened a gate for a different inspection than approved")
	}
}

func TestBridgeDependencyGateRechecksBeforeAnySideEffect(t *testing.T) {
	in, b, approved := verifiedBridgeGateFixture(t)
	gate, err := OpenBridgeDependencyGate(in, b, approved, b.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	executed := 0
	exec := func(ctx context.Context, tx BridgeDependencyTransaction) error { executed++; return nil }
	drift := func(ctx context.Context, plan BridgeDependencyPlan) error {
		return errors.New("host package state changed")
	}
	if err := gate.Run(context.Background(), drift, exec, b.ObservedAt); !errors.Is(err, ErrBridgeDependencyGate) {
		t.Fatal("host drift did not refuse the run")
	}
	if executed != 0 {
		t.Fatal("executor ran despite a failed recheck")
	}
	if err := gate.Run(context.Background(), nil, exec, b.ObservedAt); !errors.Is(err, ErrBridgeDependencyGate) || executed != 0 {
		t.Fatal("missing recheck reached the executor")
	}
	if err := gate.Run(context.Background(), func(context.Context, BridgeDependencyPlan) error { return nil }, exec, b.ExpiresAt); !errors.Is(err, ErrBridgeDependencyGate) || executed != 0 {
		t.Fatal("expired review window reached the executor")
	}
	if err := gate.Run(context.Background(), func(context.Context, BridgeDependencyPlan) error { return nil }, exec, b.ObservedAt); err != nil || executed != 1 {
		t.Fatal("a refused attempt must not consume the one approved run")
	}
}

func TestBridgeDependencyGateBlocksAmbiguousResultWithoutRetry(t *testing.T) {
	in, b, approved := verifiedBridgeGateFixture(t)
	gate, err := OpenBridgeDependencyGate(in, b, approved, b.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	executed := 0
	recheck := func(context.Context, BridgeDependencyPlan) error { return nil }
	lost := func(ctx context.Context, tx BridgeDependencyTransaction) error {
		executed++
		return errors.New("connection lost after dispatch")
	}
	if err := gate.Run(context.Background(), recheck, lost, b.ObservedAt); !errors.Is(err, ErrBridgeDependencyGate) {
		t.Fatal("an ambiguous executor result must block")
	}
	if err := gate.Run(context.Background(), recheck, lost, b.ObservedAt); !errors.Is(err, ErrBridgeDependencyGate) {
		t.Fatal("a blocked gate must stay blocked pending readback")
	}
	if executed != 1 {
		t.Fatal("a blocked gate blindly retried the transaction")
	}
}
