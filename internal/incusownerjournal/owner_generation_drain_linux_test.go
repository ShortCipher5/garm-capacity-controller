//go:build linux

package incusownerjournal

import (
	"context"
	"errors"
	"testing"
)

func TestStoppedOwnerGenerationNeverPromotesAcrossReopen(t *testing.T) {
	ctx := context.Background()
	path, scope, predecessor := newJournal(t)
	lineage := predecessor.Lineage()
	other, err := Open(ctx, path, scope, lineage)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	inFlight := Intent{1, hexID("b"), hexID("c")}
	queued := Intent{1, hexID("d"), hexID("c")}
	for _, in := range []Intent{inFlight, queued} {
		if err := predecessor.Accept(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	if err := predecessor.ClaimDispatch(ctx, inFlight); err != nil {
		t.Fatal(err)
	}

	if err := other.StopNew(ctx); err != nil {
		t.Fatal(err)
	}
	// A previously accepted but not claimed handler may arrive late. An
	// independent handle stopped acceptance before its write boundary.
	requireDenied(t, predecessor.ClaimDispatch(ctx, queued))
	if err := predecessor.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(ctx, path, scope, lineage)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	s, err := reopened.State(ctx)
	if err != nil || s != (State{Epoch: 2, Stopped: true, Accepted: 2, DispatchUnresolved: 1}) {
		t.Fatalf("local fence was mistaken for completed drain: %+v %v", s, err)
	}
	for _, next := range []Intent{{1, hexID("e"), hexID("f")}, {2, hexID("e"), hexID("f")}} {
		requireDenied(t, reopened.Accept(ctx, next))
		requireDenied(t, reopened.ClaimDispatch(ctx, next))
	}
	requireDenied(t, reopened.ClaimDispatch(ctx, inFlight))

	if newGeneration, err := Open(ctx, path, scope, hexID("1")); newGeneration != nil || !errors.Is(err, ErrJournal) {
		t.Fatal("different owner lineage adopted an incomplete drain")
	}
	if newGeneration, err := Initialize(ctx, path, scope); newGeneration != nil || !errors.Is(err, ErrJournal) {
		t.Fatal("initialize replaced incomplete drain")
	}
}
