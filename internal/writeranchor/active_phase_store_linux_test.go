//go:build linux

package writeranchor

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type activePhaseFixture struct {
	path    string
	binding ActivePhaseBinding
	key     ed25519.PrivateKey
	genesis Head
}

func activePhaseTestFixture(t *testing.T) activePhaseFixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f := activePhaseFixture{
		path: filepath.Join(dir, "active-phases.db"), key: key, genesis: Head{1, repeated("4")},
		binding: ActivePhaseBinding{
			Custodian:        Binding{repeated("1"), repeated("2"), repeated("3")},
			WriterGeneration: 4, WriterPublicKey: [ed25519.PublicKeySize]byte(pub),
		},
	}
	if err := InitializeActivePhases(context.Background(), f.path, f.binding, f.genesis); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f activePhaseFixture) open(t *testing.T, write bool) *ActivePhaseStore {
	t.Helper()
	s, err := OpenActivePhases(context.Background(), f.path, f.binding, write)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func (f activePhaseFixture) reserveSig(t *testing.T, p ActivePhaseIntent) []byte {
	t.Helper()
	m, err := ActivePhaseReservationMessage(f.binding, p)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Sign(f.key, m[:])
}

func (f activePhaseFixture) completeSig(t *testing.T, p ActivePhaseCompletion) []byte {
	t.Helper()
	m, err := ActivePhaseCompletionMessage(f.binding, p)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Sign(f.key, m[:])
}

func TestActivePhaseStoreRetainsExactOriginalAcrossReopen(t *testing.T) {
	ctx := context.Background()
	f := activePhaseTestFixture(t)
	s := f.open(t, true)
	p := ActivePhaseIntent{repeated("5"), PhaseOwnerClaim, repeated("6"), f.genesis}
	other := ActivePhaseIntent{repeated("7"), PhaseLedgerTransition, repeated("8"), f.genesis}
	after := Head{2, repeated("9")}
	complete := ActivePhaseCompletion{p, after}
	originalHold := ActivePhaseReceipt{Intent: p, Held: true}
	if out, err := s.Reserve(ctx, p, f.reserveSig(t, p)); err != nil || out != originalHold {
		t.Fatalf("reserve: %+v %v", out, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	read := f.open(t, false)
	if head, err := read.Published(ctx); head != (Head{}) || !errors.Is(err, ErrHeld) {
		t.Fatalf("unsettled phase published: %+v %v", head, err)
	}
	if got, err := read.Original(ctx, p.OperationID); err != nil || got == nil || *got != originalHold {
		t.Fatalf("hold lost on restart: %+v %v", got, err)
	}
	if got, err := read.Complete(ctx, complete, f.completeSig(t, complete)); got != (ActivePhaseReceipt{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("reader completed hold: %+v %v", got, err)
	}
	write := f.open(t, true)
	if out, err := write.Reserve(ctx, p, f.reserveSig(t, p)); err != nil || out != originalHold {
		t.Fatalf("replay did not return original hold: %+v %v", out, err)
	}
	if out, err := write.Reserve(ctx, other, f.reserveSig(t, other)); out != (ActivePhaseReceipt{}) || !errors.Is(err, ErrHeld) {
		t.Fatalf("different request bypassed hold: %+v %v", out, err)
	}
	conflicting := p
	conflicting.CommandSHA256 = repeated("a")
	alteredCompletion := ActivePhaseCompletion{conflicting, after}
	if out, err := write.Complete(ctx, alteredCompletion, f.completeSig(t, alteredCompletion)); out != (ActivePhaseReceipt{}) || !errors.Is(err, ErrConflict) {
		t.Fatalf("different intent completed hold: %+v %v", out, err)
	}
	if out, err := write.Complete(ctx, complete, f.reserveSig(t, p)); out != (ActivePhaseReceipt{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("reservation signature completed hold: %+v %v", out, err)
	}
	done := ActivePhaseReceipt{Intent: p, Next: after}
	if out, err := write.Complete(ctx, complete, f.completeSig(t, complete)); err != nil || out != done {
		t.Fatalf("complete: %+v %v", out, err)
	}
	if head, err := read.Published(ctx); err != nil || head != after {
		t.Fatalf("terminal checkpoint not durable to independent reader: %+v %v", head, err)
	}
	if out, err := write.Reserve(ctx, p, f.reserveSig(t, p)); err != nil || out != done {
		t.Fatalf("committed phase erroneously re-held: %+v %v", out, err)
	}
	if out, err := write.Complete(ctx, complete, f.completeSig(t, complete)); err != nil || out != done {
		t.Fatalf("completion replay: %+v %v", out, err)
	}
	complete.Next.CheckpointSHA256 = repeated("b")
	if out, err := write.Complete(ctx, complete, f.completeSig(t, complete)); out != (ActivePhaseReceipt{}) || !errors.Is(err, ErrConflict) {
		t.Fatalf("different terminal digest accepted: %+v %v", out, err)
	}
	if _, err := write.Reserve(ctx, other, f.reserveSig(t, other)); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale predecessor accepted without hold: %v", err)
	}

	other.Previous = after
	if _, err := write.Reserve(ctx, other, f.reserveSig(t, other)); err != nil {
		t.Fatal(err)
	}
	rollback := ActivePhaseCompletion{other, Head{3, f.genesis.CheckpointSHA256}}
	if out, err := write.Complete(ctx, rollback, f.completeSig(t, rollback)); out != (ActivePhaseReceipt{}) || !errors.Is(err, ErrConflict) {
		t.Fatalf("previously published checkpoint digest could be reused: %+v %v", out, err)
	}
	if _, err := read.Published(ctx); !errors.Is(err, ErrHeld) {
		t.Fatal("refused completion changed the active hold")
	}
}

func TestActivePhaseStoreRoleAndCompetingHolds(t *testing.T) {
	ctx := context.Background()
	f := activePhaseTestFixture(t)
	s1, s2 := f.open(t, true), f.open(t, true)
	p := ActivePhaseIntent{repeated("5"), PhaseOwnerOutcome, repeated("6"), f.genesis}
	other := ActivePhaseIntent{repeated("7"), PhaseExactRelease, repeated("8"), f.genesis}
	_, wrong, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	changed := f
	changed.binding.WriterGeneration++
	msg, err := ActivePhaseReservationMessage(f.binding, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, signed := range [][]byte{ed25519.Sign(wrong, msg[:]), changed.reserveSig(t, p)} {
		if got, err := s1.Reserve(ctx, p, signed); got != (ActivePhaseReceipt{}) || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("foreign writer or generation reserved: %+v %v", got, err)
		}
	}
	if got, err := OpenActivePhases(ctx, f.path, changed.binding, true); got != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("phase store opened with another advancing generation")
	}
	if got, err := Open(ctx, f.path, f.binding.Custodian, true); got != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("ordinary anchor API opened the phase store")
	}

	var wg sync.WaitGroup
	var outcomes [2]error
	stores := []*ActivePhaseStore{s1, s2}
	requests := []ActivePhaseIntent{p, other}
	signatures := [][]byte{f.reserveSig(t, p), f.reserveSig(t, other)}
	start := make(chan struct{})
	for i := range stores {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, outcomes[i] = stores[i].Reserve(ctx, requests[i], signatures[i])
		}(i)
	}
	close(start)
	wg.Wait()
	firstWon := outcomes[0] == nil && errors.Is(outcomes[1], ErrHeld)
	secondWon := outcomes[1] == nil && errors.Is(outcomes[0], ErrHeld)
	if firstWon == secondWon {
		t.Fatalf("more or less than one durable hold: %+v", outcomes)
	}
	if st, err := s1.Inspect(ctx); err != nil || st.Pending == nil ||
		(firstWon && *st.Pending != p) || (secondWon && *st.Pending != other) {
		t.Fatalf("winning hold not durable: %+v %v", st, err)
	}
}

func TestActivePhaseStoreRefusesSchemaDriftAndReinitialization(t *testing.T) {
	ctx := context.Background()
	f := activePhaseTestFixture(t)
	s := f.open(t, true)
	if err := InitializeActivePhases(ctx, f.path, f.binding, f.genesis); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("existing custody recreated: %v", err)
	}
	if _, err := s.base.db.Exec("DROP TRIGGER active_phase_update"); err != nil {
		t.Fatal(err)
	}
	if st, err := s.Inspect(ctx); st != (ActivePhaseStatus{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unverified catalog responded: %+v %v", st, err)
	}
}
