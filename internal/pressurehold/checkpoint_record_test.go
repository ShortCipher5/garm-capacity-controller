package pressurehold

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

type fixtureCheckpointBackend struct {
	record       []byte
	stale        bool
	commitErr    error
	loads, swaps int
}

func (b *fixtureCheckpointBackend) Load(_ context.Context, limit int) ([]byte, error) {
	b.loads++
	if len(b.record) > limit {
		return nil, ErrInvalid
	}
	return bytes.Clone(b.record), nil
}

func (b *fixtureCheckpointBackend) CompareAndSwap(_ context.Context, old, next []byte) (bool, error) {
	b.swaps++
	if b.stale || !bytes.Equal(old, b.record) {
		return false, nil
	}
	b.record = bytes.Clone(next)
	return true, b.commitErr
}

func TestCheckpointRecordRepository(t *testing.T) {
	ctx := context.Background()
	authority := [32]byte{1}
	initial, err := NewDisabledCheckpoint(authority, []RosterHost{{"alpha", strings.Repeat("a", 64)}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := encodeCheckpointRecord(initial)
	if err != nil {
		t.Fatal(err)
	}
	backend := &fixtureCheckpointBackend{record: raw}
	repo, err := NewCheckpointRepository(backend, authority)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Current(ctx); !errors.Is(err, ErrUninitialized) {
		t.Fatal("disabled record was readable", err)
	}
	if err := repo.EnableReadOnly(ctx, 1); err != nil {
		t.Fatal(err)
	}
	c, err := repo.Current(ctx)
	if err != nil || c.Generation != 2 {
		t.Fatal("did not read committed checkpoint", err)
	}
	backend.stale = true
	if err := repo.BeginRestore(ctx, 2); !errors.Is(err, ErrConflict) {
		t.Fatal("CAS conflict was not surfaced", err)
	}
	backend.stale = false
	if err := repo.BeginRestore(ctx, 2); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewCheckpointRepository(backend, authority)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Current(ctx); !errors.Is(err, ErrUninitialized) {
		t.Fatal("restore phase was readable after reopen", err)
	}
	if err := reopened.EnableReadOnly(ctx, 3); !errors.Is(err, ErrInvalid) {
		t.Fatal("unreconciled restore allowed enablement", err)
	}
	if err := reopened.FinishRestore(ctx, 3, ReconciledHoldEvidence{c, [32]byte{1}}); !errors.Is(err, ErrInvalid) {
		t.Fatal("stale evidence passed", err)
	}
	c.Generation = 3
	if err := reopened.FinishRestore(ctx, 3, ReconciledHoldEvidence{c, [32]byte{1}}); err != nil {
		t.Fatal(err)
	}
	if err := reopened.EnableReadOnly(ctx, 4); err != nil {
		t.Fatal(err)
	}
	if c, err = reopened.Current(ctx); err != nil || c.Generation != 5 {
		t.Fatal("restore did not advance committed generation", err)
	}
	tampered := []byte(strings.Replace(string(raw), "\"Version\":1", "\"Version\":1,\"Version\":1", 1))
	for _, invalid := range [][]byte{nil, tampered, append(bytes.Clone(raw), ' '), make([]byte, checkpointRecordLimit+1)} {
		if _, err := decodeCheckpointRecord(invalid, authority); !errors.Is(err, ErrInvalid) {
			t.Fatal("noncanonical record accepted", err)
		}
	}
	if _, err := decodeCheckpointRecord(raw, [32]byte{2}); !errors.Is(err, ErrInvalid) {
		t.Fatal("wrong authority accepted", err)
	}
}

func TestCheckpointRepositoryAmbiguousCommitAndCancellation(t *testing.T) {
	ctx := context.Background()
	authority := [32]byte{1}
	initial, err := NewDisabledCheckpoint(authority, []RosterHost{{"alpha", strings.Repeat("a", 64)}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := encodeCheckpointRecord(initial)
	if err != nil {
		t.Fatal(err)
	}
	backend := &fixtureCheckpointBackend{record: raw}
	repo, err := NewCheckpointRepository(backend, authority)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.EnableReadOnly(ctx, 1); err != nil {
		t.Fatal(err)
	}
	ambiguous := errors.New("lost commit acknowledgement")
	backend.commitErr = ambiguous
	loads, swaps := backend.loads, backend.swaps
	if err := repo.BeginRestore(ctx, 2); !errors.Is(err, ambiguous) || backend.loads != loads+1 || backend.swaps != swaps+1 {
		t.Fatalf("ambiguous result retried or swallowed: %v", err)
	}
	if c, err := repo.Current(ctx); !errors.Is(err, ErrUninitialized) || c.Generation != 0 {
		t.Fatalf("committed restore returned a readable checkpoint: %+v %v", c, err)
	}
	s, err := decodeCheckpointRecord(backend.record, authority)
	c, phase := s.Inspect()
	if err != nil || phase != CheckpointRestoring || c.Generation != 3 {
		t.Fatalf("unexpected committed record: %v %d %v", phase, c.Generation, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	loads, swaps = backend.loads, backend.swaps
	if _, err := repo.Current(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled read: %v", err)
	}
	if err := repo.BeginRestore(canceled, 3); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled write: %v", err)
	}
	if backend.loads != loads || backend.swaps != swaps {
		t.Fatal("pre-canceled operation contacted backend")
	}
}
