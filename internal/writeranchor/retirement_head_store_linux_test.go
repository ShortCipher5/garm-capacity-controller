//go:build linux

package writeranchor

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestProvisionedRetirementHeadsDoesNotBootstrapOrShareDevice(t *testing.T) {
	journal, binding, pin, s := fixture(t)
	e := RetirementEnrollment{Binding: binding, OwnerSPKISHA256: repeated("1"), OwnerGeneration: repeated("2")}
	authority, lineage := repeated("3"), repeated("4")
	b, err := RetirementHeadBinding(e, authority, lineage)
	if err != nil {
		t.Fatal(err)
	}
	replacement := e
	replacement.OwnerGeneration = repeated("5")
	newBinding, err := RetirementHeadBinding(replacement, authority, lineage)
	if err != nil || newBinding == b {
		t.Fatalf("replacement shared enrollment: %v %v", newBinding, err)
	}
	missing := filepath.Join(filepath.Dir(journal), "missing-head.db")
	if _, err := OpenProvisionedRetirementHeads(t.Context(), missing, e, authority, lineage, pin, s); err == nil {
		t.Fatal("adopted unprovisioned head")
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing authority was created: %v", err)
	}
	if err := Initialize(t.Context(), missing, b, pin); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenProvisionedRetirementHeads(t.Context(), missing, e, authority, lineage, pin, s); err == nil {
		t.Fatal("accepted same-device head")
	}
}
