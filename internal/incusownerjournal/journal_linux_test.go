package incusownerjournal

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func hexID(letter string) string { return strings.Repeat(letter, 64) }

func newJournal(t *testing.T) (string, string, *Journal) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path, scope := filepath.Join(dir, "owner.db"), hexID("a")
	j, err := Initialize(context.Background(), path, scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return path, scope, j
}

func requireDenied(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denial, got %v", err)
	}
}

func TestAcceptedAndClaimPersistAcrossRestart(t *testing.T) {
	path, scope, j := newJournal(t)
	ctx := context.Background()
	first := Intent{1, hexID("b"), hexID("c")}
	queued := Intent{1, hexID("d"), hexID("c")}
	requireDenied(t, j.ClaimDispatch(ctx, first))
	if err := j.Accept(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := j.Accept(ctx, queued); err != nil {
		t.Fatal(err)
	}
	requireDenied(t, j.Accept(ctx, first))
	wrong := first
	wrong.PayloadDigest = hexID("e")
	requireDenied(t, j.ClaimDispatch(ctx, wrong))
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path, scope, j.Lineage())
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.ClaimDispatch(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}

	afterLostResult, err := Open(ctx, path, scope, j.Lineage())
	if err != nil {
		t.Fatal(err)
	}
	defer afterLostResult.Close()
	s, err := afterLostResult.State(ctx)
	if err != nil || s != (State{Epoch: 1, Accepted: 2, DispatchUnresolved: 1}) {
		t.Fatalf("state %+v %v", s, err)
	}
	requireDenied(t, afterLostResult.ClaimDispatch(ctx, first))
	requireDenied(t, afterLostResult.ClaimDispatch(ctx, queued))
	requireDenied(t, afterLostResult.Accept(ctx, Intent{1, hexID("e"), hexID("c")}))
	if err := afterLostResult.StopNew(ctx); err != nil {
		t.Fatal(err)
	}
	stopped, err := afterLostResult.State(ctx)
	if err != nil || stopped != (State{Epoch: 2, Stopped: true, Accepted: 2, DispatchUnresolved: 1}) {
		t.Fatalf("state %+v %v", stopped, err)
	}
}

func TestSecondHandleAndIrreversibleEpoch(t *testing.T) {
	path, scope, owner := newJournal(t)
	ctx := context.Background()
	other, err := Open(ctx, path, scope, owner.Lineage())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	in := Intent{1, hexID("b"), hexID("c")}
	if err := owner.Accept(ctx, in); err != nil {
		t.Fatal(err)
	}
	begin := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, j := range []*Journal{owner, other} {
		wg.Add(1)
		go func(j *Journal) { defer wg.Done(); <-begin; results <- j.ClaimDispatch(ctx, in) }(j)
	}
	close(begin)
	wg.Wait()
	close(results)
	count := 0
	for err := range results {
		if err == nil {
			count++
		} else {
			requireDenied(t, err)
		}
	}
	if count != 1 {
		t.Fatalf("%d dispatch claims", count)
	}
	if err := other.StopNew(ctx); err != nil {
		t.Fatal(err)
	}
	if err := owner.StopNew(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := owner.State(ctx)
	if err != nil || !s.Stopped || s.Epoch != 2 || s.DispatchUnresolved != 1 {
		t.Fatalf("state %+v %v", s, err)
	}
	for _, epoch := range []int64{1, 2, 3} {
		requireDenied(t, owner.Accept(ctx, Intent{epoch, hexID("e"), hexID("c")}))
		requireDenied(t, owner.ClaimDispatch(ctx, Intent{epoch, hexID("b"), hexID("c")}))
	}
}

func TestStopNewBlocksPreviouslyAcceptedDispatchOnBothHandles(t *testing.T) {
	path, scope, j := newJournal(t)
	ctx := context.Background()
	in := Intent{1, hexID("b"), hexID("c")}
	if err := j.Accept(ctx, in); err != nil {
		t.Fatal(err)
	}
	other, err := Open(ctx, path, scope, j.Lineage())
	if err != nil {
		t.Fatal(err)
	}
	if err := other.StopNew(ctx); err != nil {
		t.Fatal(err)
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	requireDenied(t, j.ClaimDispatch(ctx, in))
	reopened, err := Open(ctx, path, scope, j.Lineage())
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	requireDenied(t, reopened.ClaimDispatch(ctx, in))
}

func TestExistingDatabaseCannotBeBootstrappedOrOpenedOutsideBinding(t *testing.T) {
	path, scope, j := newJournal(t)
	ctx := context.Background()
	for _, pair := range [][2]string{{hexID("b"), j.Lineage()}, {scope, hexID("b")}} {
		if bad, err := Open(ctx, path, pair[0], pair[1]); bad != nil || !errors.Is(err, ErrJournal) {
			t.Fatalf("bad binding accepted %v", err)
		}
	}
	if bad, err := Initialize(ctx, path, scope); bad != nil || !errors.Is(err, ErrJournal) {
		t.Fatalf("existing path bootstrapped %v", err)
	}
	if bad, err := Open(ctx, path+".missing", scope, j.Lineage()); bad != nil || !errors.Is(err, ErrJournal) {
		t.Fatalf("missing path opened %v", err)
	}
	alias := path + ".link"
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	if bad, err := Open(ctx, alias, scope, j.Lineage()); bad != nil || !errors.Is(err, ErrJournal) {
		t.Fatalf("symlink path opened %v", err)
	}
}

func TestDispatchSurvivesProcessExit(t *testing.T) {
	ctx := context.Background()
	in := Intent{1, hexID("b"), hexID("c")}
	if os.Getenv("INCUS_OWNER_JOURNAL_CRASH_FIXTURE") == "1" {
		args := os.Args[len(os.Args)-3:]
		j, err := Open(ctx, args[0], args[1], args[2])
		if err != nil {
			t.Fatal(err)
		}
		if err := j.ClaimDispatch(ctx, in); err != nil {
			t.Fatal(err)
		}
		// Deliberately exit without recording a result or closing the database.
		os.Exit(27)
	}
	path, scope, j := newJournal(t)
	if err := j.Accept(ctx, in); err != nil {
		t.Fatal(err)
	}
	proc := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDispatchSurvivesProcessExit$", "--", path, scope, j.Lineage())
	proc.Env = append(os.Environ(), "INCUS_OWNER_JOURNAL_CRASH_FIXTURE=1")
	output, err := proc.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 27 {
		t.Fatalf("fixture did not exit after grant: %v %s", err, output)
	}
	s, err := j.State(ctx)
	if err != nil || s.DispatchUnresolved != 1 {
		t.Fatalf("unresolved intent lost: %+v %v", s, err)
	}
	requireDenied(t, j.ClaimDispatch(ctx, in))
}
