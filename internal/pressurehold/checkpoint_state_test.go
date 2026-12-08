package pressurehold

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func TestCheckpointStateRestoreInterlock(t *testing.T) {
	roster := []RosterHost{{"alpha", strings.Repeat("a", 64)}}
	disabled, err := NewDisabledCheckpoint([32]byte{1}, roster)
	if err != nil {
		t.Fatal(err)
	}
	roster[0].Host = "modified"
	active, err := disabled.EnableReadOnly()
	if err != nil {
		t.Fatal(err)
	}
	original, err := active.ReadCheckpoint()
	if err != nil || original.Roster[0].Host != "alpha" {
		t.Fatal("input roster was aliased", err)
	}
	restoring, err := active.BeginRestore()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restoring.ReadCheckpoint(); !errors.Is(err, ErrUninitialized) {
		t.Fatal("restore exposed a checkpoint", err)
	}
	if _, err := restoring.EnableReadOnly(); !errors.Is(err, ErrInvalid) {
		t.Fatal("restore skipped reconciliation", err)
	}
	if _, err := restoring.ReplaceRoster(original.Roster); !errors.Is(err, ErrInvalid) {
		t.Fatal("roster changed mid-restore", err)
	}
	checkpoint, phase := restoring.Inspect()
	if phase != CheckpointRestoring || checkpoint.Generation <= original.Generation {
		t.Fatal("restore did not fence cached readers")
	}
	if _, err := restoring.FinishRestore(ReconciledHoldEvidence{original, [32]byte{1}}); !errors.Is(err, ErrInvalid) {
		t.Fatal("stale evidence accepted", err)
	}
	reconciled, err := restoring.FinishRestore(ReconciledHoldEvidence{checkpoint, [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reconciled.ReadCheckpoint(); !errors.Is(err, ErrUninitialized) {
		t.Fatal("reconciliation silently enabled reads", err)
	}
	next, err := reconciled.EnableReadOnly()
	if err != nil {
		t.Fatal(err)
	}
	final, err := next.ReadCheckpoint()
	if err != nil || final.Generation <= checkpoint.Generation || final.Roster[0] != original.Roster[0] {
		t.Fatal("resume reused previous generation or changed roster", err)
	}
}

func TestCheckpointStateRosterABAAndOverflow(t *testing.T) {
	a := []RosterHost{{"alpha", strings.Repeat("a", 64)}}
	b := []RosterHost{{"alpha", strings.Repeat("b", 64)}}
	initial, err := NewDisabledCheckpoint([32]byte{1}, a)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := initial.ReplaceRoster(b)
	if err != nil {
		t.Fatal(err)
	}
	returned, err := changed.ReplaceRoster(a)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, _ := returned.Inspect()
	if checkpoint.Generation != 3 || checkpoint.Roster[0] != a[0] {
		t.Fatal("ABA enrollment reused generation")
	}
	checkpoint.Roster[0] = b[0]
	fresh, _ := returned.Inspect()
	if fresh.Roster[0] != a[0] {
		t.Fatal("inspection exposed mutable roster")
	}
	returned.checkpoint.Generation = math.MaxUint64
	if _, err := returned.EnableReadOnly(); !errors.Is(err, ErrInvalid) {
		t.Fatal("overflow did not fail closed", err)
	}
}
