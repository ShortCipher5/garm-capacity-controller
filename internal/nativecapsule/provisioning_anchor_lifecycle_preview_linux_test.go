//go:build linux

package nativecapsule

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capsulepeer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeboundary"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedevice"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeids"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
)

func TestProvisioningBirthLifecycleClosesAcrossStageAndRunning(t *testing.T) {
	ctx := context.Background()
	f := newProvisioningAnchorFixture(t)
	a := f.create(t)
	if err := a.pinApprovedPlan(ctx, f.plan); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.statePath, f.birth)
	f.writePair(t, path, f.plan)
	// Model only the transfer of a real descriptor anchor. Nil process and
	// storage authorities are never interpreted as a valid capsule.
	s := &Staged{birth: nativeids.Record{BirthID: f.birth}, directory: path, provisioningBirth: a}
	r := &Running{staged: s}
	if r.BirthID() != f.birth || !r.staged.optionalProvisioningBirthCurrent(ctx) || r.staged.provisioningBirth.verify(ctx) != nil {
		t.Fatal("fresh anchored directory unavailable")
	}
	s.Close()
	if r.staged.optionalProvisioningBirthCurrent(ctx) || a.verify(ctx) != ErrCapsule {
		t.Fatal("Staged.Close retained authority through the Running reference")
	}
	for _, entry := range []string{"provision-attempt.json", "provision-complete.json"} {
		if _, err := os.Stat(filepath.Join(path, entry)); err != nil {
			t.Fatal("close changed durable records:", err)
		}
	}
}

func TestProvisioningBirthLifecycleRefusesMovedAttachment(t *testing.T) {
	ctx := context.Background()
	f := newProvisioningAnchorFixture(t)
	a := f.create(t)
	path := filepath.Join(f.statePath, f.birth)
	s := &Staged{birth: nativeids.Record{BirthID: f.birth}, directory: path, provisioningBirth: a}
	r := &Running{staged: s}
	if !s.optionalProvisioningBirthCurrent(ctx) {
		t.Fatal("fresh directory unavailable")
	}
	detached := filepath.Join(f.statePath, "previous")
	if err := os.Rename(path, detached); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if r.staged.optionalProvisioningBirthCurrent(ctx) {
		t.Fatal("moved attachment did not refuse")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(detached, path); err != nil {
		t.Fatal(err)
	}
	if r.staged.optionalProvisioningBirthCurrent(ctx) {
		t.Fatal("old staged lifecycle could be revived")
	}
	if !(&Staged{}).optionalProvisioningBirthCurrent(ctx) {
		t.Fatal("standard non-opted-in constructor incorrectly requires a preview anchor")
	}
}

func TestProvisioningBirthLifecycleNeverFallsBackOnUnqualifiedRoot(t *testing.T) {
	ctx := context.Background()
	f := newProvisioningAnchorFixture(t)
	a, err := createArtifactProvisioningBirthPreview(ctx, nativezfs.HostArtifactRoot{}, f.statePath, f.birth)
	if err != ErrCapsule || a.state != nil {
		t.Fatal("unqualified artifact state unexpectedly accepted", err)
	}
	if _, err := os.Stat(filepath.Join(f.statePath, f.birth)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview created a legacy fallback directory: %v", err)
	}
	s, err := startWithAnchoredProvisioningPreview(ctx, Configuration{StateParent: f.statePath}, nativeboundary.Observation{}, nativedevice.Boundary{}, capsulepeer.PartitionSpec{}, nativezfs.HostArtifactRoot{})
	if err != ErrCapsule || s != nil {
		t.Fatal("unqualified capsule constructor reached side effects", err)
	}
}
