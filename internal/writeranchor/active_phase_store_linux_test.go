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

	"golang.org/x/sys/unix"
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
	if !activePhaseWritableFS(dir) {
		t.Skip("phase durability fixture requires a non-TMPFS temp directory")
	}
	f := activePhaseFixture{
		path: filepath.Join(dir, "active-phases.db"), key: key, genesis: Head{1, repeated("4")},
		binding: ActivePhaseBinding{
			Custodian:        Binding{repeated("1"), repeated("2"), repeated("3")},
			WriterGeneration: 4, WriterPublicKey: [ed25519.PublicKeySize]byte(pub), GenesisSHA256: repeated("4"),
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
	if out, err := write.Reserve(ctx, p, f.reserveSig(t, p)); out != (ActivePhaseReceipt{}) || !errors.Is(err, ErrHeld) {
		t.Fatalf("held replay returned another reservation success: %+v %v", out, err)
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

func TestActivePhaseStoreRequiresExternallyPinnedGenesis(t *testing.T) {
	ctx := context.Background()
	f := activePhaseTestFixture(t)
	wrong := f.binding
	wrong.GenesisSHA256 = repeated("f")
	if wrong.GenesisSHA256 == f.genesis.CheckpointSHA256 {
		t.Fatal("wrong-genesis fixture is not distinct")
	}
	for _, write := range []bool{false, true} {
		if s, err := OpenActivePhases(ctx, f.path, wrong, write); s != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("opened with wrong genesis (write=%v): %v", write, err)
		}
	}
	path := filepath.Join(filepath.Dir(f.path), "wrong-genesis.db")
	if err := InitializeActivePhases(ctx, path, wrong, f.genesis); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("initialized against mismatched genesis: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrong genesis created a file: %v", err)
	}
	s := f.open(t, true)
	intent := ActivePhaseIntent{repeated("5"), PhaseOwnerClaim, repeated("6"), f.genesis}
	foreign := f
	foreign.binding = wrong
	if out, err := s.Reserve(ctx, intent, foreign.reserveSig(t, intent)); out != (ActivePhaseReceipt{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("same key but different enrolled genesis signed a reservation: %+v %v", out, err)
	}
	if got, err := s.Published(ctx); err != nil || got != f.genesis {
		t.Fatalf("wrong-genesis checks altered correct checkpoint: %+v %v", got, err)
	}
}

func TestActivePhaseStoreRefusesVolatileWritableFilesystem(t *testing.T) {
	var fs unix.Statfs_t
	if err := unix.Statfs("/dev/shm", &fs); err != nil || uint32(fs.Type) != unix.TMPFS_MAGIC {
		t.Skip("local TMPFS fixture unavailable")
	}
	dir, err := os.MkdirTemp("/dev/shm", "writeranchor-phase-test-")
	if err != nil {
		t.Skip("local TMPFS fixture not writable")
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx := context.Background()
	f := activePhaseTestFixture(t)
	path := filepath.Join(dir, "phase-fixture.db")
	if activePhaseWritableFS(dir) {
		t.Fatal("verified TMPFS path classified as writable durable custody")
	}
	if err := InitializeActivePhases(ctx, path, f.binding, f.genesis); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("phase store initialized on TMPFS: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("TMPFS refusal created a file: %v", err)
	}
	raw, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := OpenActivePhases(ctx, path, f.binding, true); s != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("writable reopen admitted staged TMPFS copy: %v", err)
	}
	// This targeted restriction does not change diagnostic read access.
	s, err := OpenActivePhases(ctx, path, f.binding, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if head, err := s.Published(ctx); err != nil || head != f.genesis {
		t.Fatalf("read-only staged fixture not observable: %+v %v", head, err)
	}
}

func TestActivePhaseMessagesRequireEnrolledPrimeOrderWriterKey(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	binding := ActivePhaseBinding{
		Custodian:        Binding{repeated("1"), repeated("2"), repeated("3")},
		WriterGeneration: 4, WriterPublicKey: [ed25519.PublicKeySize]byte(pub), GenesisSHA256: repeated("4"),
	}
	intent := ActivePhaseIntent{repeated("5"), PhaseOwnerClaim, repeated("6"), Head{1, binding.GenesisSHA256}}
	completion := ActivePhaseCompletion{intent, Head{2, repeated("7")}}
	if _, err := ActivePhaseReservationMessage(binding, intent); err != nil {
		t.Fatal(err)
	}
	if _, err := ActivePhaseCompletionMessage(binding, completion); err != nil {
		t.Fatal(err)
	}

	// A nonzero canonical identity encoding is not an enrolled signer.
	binding.WriterPublicKey = [ed25519.PublicKeySize]byte{1}
	if _, err := ActivePhaseReservationMessage(binding, intent); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("identity key accepted for reservation: %v", err)
	}
	if _, err := ActivePhaseCompletionMessage(binding, completion); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("identity key accepted for completion: %v", err)
	}
}
