//go:build linux

package nativecapsule

import (
	"context"
	"errors"
	"os"
	"testing"
)

func TestOpenAndQualifyHeldProcRoot(t *testing.T) {
	ctx := t.Context()

	// Invalid/unqualified roots must always fail closed.
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()

	canceled, cancel := context.WithCancel(ctx)
	cancel()

	if err := QualifyHeldProcRoot(ctx, nil); !errors.Is(err, ErrCapsule) {
		t.Fatalf("nil proc root accepted: %v", err)
	}
	if err := QualifyHeldProcRoot(ctx, dir); !errors.Is(err, ErrCapsule) {
		t.Fatalf("non-procfs directory accepted: %v", err)
	}
	if err := QualifyHeldProcRoot(canceled, dir); !errors.Is(err, ErrCapsule) {
		t.Fatalf("canceled context accepted: %v", err)
	}
	if root, err := OpenQualifiedOwnerProcRoot(canceled); root != nil || !errors.Is(err, ErrCapsule) {
		t.Fatalf("canceled open succeeded: %v %v", root, err)
	}

	root, err := OpenQualifiedOwnerProcRoot(ctx)
	if err != nil {
		t.Fatalf("OpenQualifiedOwnerProcRoot failed on local Linux /proc: %v", err)
	}
	defer root.Close()
	if err := QualifyHeldProcRoot(ctx, root); err != nil {
		t.Fatalf("re-qualifying held owner proc root failed: %v", err)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if err := QualifyHeldProcRoot(ctx, root); !errors.Is(err, ErrCapsule) {
		t.Fatalf("closed proc root accepted: %v", err)
	}
}
