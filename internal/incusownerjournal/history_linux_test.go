//go:build linux

package incusownerjournal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestObserveHistoryRetainsExactOperationWithoutSettlement(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "owner.sqlite")
	scope := strings.Repeat("a", 64)
	j, err := Initialize(ctx, path, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	lineage := j.Lineage()
	observe := func(review *Intent) HistoryObservation {
		t.Helper()
		v, err := ObserveHistory(ctx, path, scope, lineage, review)
		if err != nil || v.SchemaVersion != 2 || v.Digest == ([32]byte{}) {
			t.Fatal(v, err)
		}
		return v
	}
	orig := observe(nil)
	intent := Intent{Epoch: 1, Request: strings.Repeat("c", 64), PayloadDigest: strings.Repeat("d", 64)}
	if err := j.Accept(ctx, intent); err != nil {
		t.Fatal(err)
	}
	accepted := observe(&intent)
	if accepted.Generation != orig.Generation+1 || accepted.Digest == orig.Digest || accepted.Reviewed != "accepted" {
		t.Fatal(accepted)
	}
	for _, bad := range []Intent{
		{Epoch: 1, Request: intent.Request, PayloadDigest: strings.Repeat("e", 64)},
		{Epoch: 1, Request: strings.Repeat("e", 64), PayloadDigest: intent.PayloadDigest},
		{Epoch: 2, Request: intent.Request, PayloadDigest: intent.PayloadDigest},
	} {
		if _, err := ObserveHistory(ctx, path, scope, lineage, &bad); err == nil {
			t.Fatal("foreign operation accepted")
		}
	}
	for _, pins := range [][2]string{{strings.Repeat("e", 64), lineage}, {scope, strings.Repeat("e", 64)}} {
		if _, err := ObserveHistory(ctx, path, pins[0], pins[1], &intent); !errors.Is(err, ErrJournal) {
			t.Fatal("foreign scope/lineage accepted", err)
		}
	}
	if err := j.ClaimDispatch(ctx, intent); err != nil {
		t.Fatal(err)
	}
	claimed := observe(&intent)
	if claimed.Generation != accepted.Generation+1 || claimed.Digest == accepted.Digest || claimed.Reviewed != "claimed_unresolved" {
		t.Fatal(claimed)
	}
	if err := j.recordTerminalWitness(ctx, scope, intent.Request, intent.PayloadDigest, strings.Repeat("f", 64)); err != nil {
		t.Fatal(err)
	}
	terminal := observe(&intent)
	if terminal.Generation != claimed.Generation+1 || terminal.Digest == claimed.Digest || terminal.Reviewed != "terminal_evidence_retained_not_settled" {
		t.Fatal(terminal)
	}
	state, err := j.State(ctx)
	if err != nil || state.DispatchUnresolved != 1 {
		t.Fatal("observation/evidence settled a claimed operation", state, err)
	}
	if err := j.StopNew(ctx); err != nil {
		t.Fatal(err)
	}
	stopped := observe(nil)
	if stopped.Generation != terminal.Generation+1 || stopped.Digest == terminal.Digest || !stopped.Stopped {
		t.Fatal(stopped)
	}
	if err := j.StopNew(ctx); err != nil || observe(nil) != stopped {
		t.Fatal("repeat stop changed head", err)
	}
}
