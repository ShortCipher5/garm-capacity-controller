//go:build linux

package nativecapsule

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
)

func TestAnchoredPreviewStampReadbackRequiresOriginalWrittenPair(t *testing.T) {
	ctx := context.Background()
	f := newProvisioningAnchorFixture(t)
	a := f.create(t)
	if err := a.pinApprovedPlan(ctx, f.plan); err != nil {
		t.Fatal(err)
	}
	if a.writeExpectedStamp(ctx, f.plan, true) != ErrCapsule {
		t.Fatal("complete without attempt")
	}
	if err := a.writeExpectedStamp(ctx, f.plan, false); err != nil {
		t.Fatal(err)
	}
	if a.writeExpectedStamp(ctx, f.plan, false) != ErrCapsule || a.verifyCommitted(ctx, f.plan) != ErrCapsule {
		t.Fatal("repeated attempt or attempt alone permitted")
	}
	if err := a.writeExpectedStamp(ctx, f.plan, true); err != nil {
		t.Fatal(err)
	}
	if a.verifyCommitted(ctx, strings.Repeat("c", 64)) != ErrCapsule || a.writeExpectedStamp(ctx, f.plan, true) != ErrCapsule {
		t.Fatal("changed approval or repeated completion accepted")
	}
	if err := a.verifyCommitted(ctx, f.plan); err != nil {
		t.Fatal("exact writer-held pair failed storage-only readback", err)
	}
	birthPath := filepath.Join(f.statePath, f.birth)
	entry := filepath.Join(birthPath, "provision-complete.json")
	bytes, err := os.ReadFile(entry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(entry, filepath.Join(birthPath, "original-complete")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entry, bytes, 0600); err != nil {
		t.Fatal(err)
	}
	if a.verifyCommitted(ctx, f.plan) != ErrCapsule {
		t.Fatal("same-byte replacement counted as original")
	}
}

func TestAnchoredPreviewRejectsStampFilesItDidNotWrite(t *testing.T) {
	ctx := context.Background()
	f := newProvisioningAnchorFixture(t)
	a := f.create(t)
	if err := a.pinApprovedPlan(ctx, f.plan); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.statePath, f.birth)
	f.writePair(t, path, f.plan)
	if a.verifyCommitted(ctx, f.plan) != ErrCapsule || a.writeExpectedStamp(ctx, f.plan, false) != ErrCapsule ||
		a.verifyCommitted(ctx, f.plan) != ErrCapsule {
		t.Fatal("a pathname pair or existing attempt was adopted")
	}
	if _, err := os.Stat(filepath.Join(path, "provision-complete.json")); err != nil {
		t.Fatal("refusal removed existing evidence", err)
	}
}

func TestAnchoredPreviewNoMissingLiveOwnerOrPlan(t *testing.T) {
	f := newProvisioningAnchorFixture(t)
	r := &Running{staged: &Staged{provisioningBirth: f.create(t)}}
	ctx := context.Background()
	p, err := r.PinAnchoredProvisioningPreview(ctx, f.plan)
	if err != ErrCapsule || p != (AnchoredProvisioningPreview{}) ||
		p.Verify(ctx, nativeegress.Birth{}) != ErrCapsule ||
		r.verifyExecutionBoundaryPreview(ctx, nativeegress.Birth{}, "") != ErrCapsule {
		t.Fatal("directory alone minted execution preview", err)
	}
}
