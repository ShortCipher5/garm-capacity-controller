//go:build linux

package custodywitness

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusownerjournal"
)

func TestWitnessRejectsRestoredRealOwnerSQLiteAfterReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "owner.db")
	scope := strings.Repeat("a", 64)
	journal, err := incusownerjournal.Initialize(ctx, path, scope)
	if err != nil {
		t.Fatal(err)
	}
	lineage := journal.Lineage()
	intent := incusownerjournal.Intent{Epoch: 1, Request: strings.Repeat("c", 64), PayloadDigest: strings.Repeat("d", 64)}
	if err := journal.Accept(ctx, intent); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	observe := func() Pair {
		t.Helper()
		o, err := incusownerjournal.ObserveHistory(ctx, path, scope, lineage, &intent)
		if err != nil {
			t.Fatal(err)
		}
		return Pair{Controller: Cursor{Generation: 1, Digest: digest("fixed controller fixture")}, Owner: Cursor{Generation: o.Generation, Digest: o.Digest}}
	}
	initial := observe()
	w := fresh(t)
	if err := w.InitializeFresh(initial); err != nil {
		t.Fatal(err)
	}
	reopened, err := incusownerjournal.Open(ctx, path, scope, lineage)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.ClaimDispatch(ctx, intent); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	current := observe()
	if err := w.Advance(initial, current); err != nil {
		t.Fatal(err)
	}
	custodian := Witness{Directory: w.Directory, Authority: w.Authority, Scope: w.Scope}
	if err := custodian.CheckExact(observe()); err != nil {
		t.Fatal(err)
	}
	// Roll back the actual SQLite bytes in isolation; same lineage remains
	// locally valid, but the independent custodian refuses its old head.
	checkpoint(t, path, old)
	if rollback := observe(); rollback != initial || !errors.Is(custodian.CheckExact(rollback), ErrWitness) {
		t.Fatalf("restored owner history passed independent witness: %+v", rollback)
	}
}
