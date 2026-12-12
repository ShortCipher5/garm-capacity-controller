//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"golang.org/x/sys/unix"
)

// This fixture is explicitly enabled inside a disposable Linux 6.12 guest.
// The image is ext4 and uses the same UUID as testEnrollment.
func TestGuardedDirPhysicalWithdrawalAfterBusyOriginalExport(t *testing.T) {
	image := os.Getenv("GARM_TEST_GUARDED_DIR_EXT4_IMAGE")
	if image == "" {
		t.Skip("requires a private loop device and disposable ext4 image")
	}
	root := makeExt4TempDir(t)
	e, original := testEnrollment()
	e.Paths.BackingDirectory = filepath.Join(root, "backing")
	e.Paths.BackingFile = filepath.Join(e.Paths.BackingDirectory, "image")
	e.Paths.SourceDirectory = filepath.Join(root, "source")
	for _, dir := range []string{e.Paths.BackingDirectory, e.Paths.SourceDirectory} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	seed, err := os.Open(image)
	if err != nil {
		t.Fatal(err)
	}
	defer seed.Close()
	backing, err := os.OpenFile(e.Paths.BackingFile, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer backing.Close()
	size, err := io.Copy(backing, seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Fallocate(int(backing.Fd()), 0, 0, size); err != nil {
		t.Fatal(err)
	}
	a := e.Allocation
	a.AllocatedBytes = uint64(size)
	a.BackingDirectory, err = statxDirMountPath(e.Paths.BackingDirectory)
	if err != nil {
		t.Fatal(err)
	}
	a.BackingFile, err = statxDirMount(int(backing.Fd()), unix.S_IFREG)
	if err != nil {
		t.Fatal(err)
	}
	fx := productionAllocEffects()
	a.KernelRelease, a.BootID, a.MountNamespaceInode, err = fx.hostIdentity()
	if err != nil {
		t.Fatal(err)
	}
	index, seq, control, loop, err := bindBackingLoop(t.Context(), int(backing.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(control)
	if err := unix.Close(loop); err != nil {
		t.Fatal(err)
	}
	if err := backing.Close(); err != nil {
		t.Fatal(err)
	}
	a.LoopIndex, a.DiskSequence = index, seq
	if err := fx.mountSource(fmt.Sprintf("/dev/loop%d", index), e.Paths.SourceDirectory); err != nil {
		t.Fatal(err)
	}
	defer unix.Unmount(e.Paths.SourceDirectory, 0)
	a.SourceDirectory, err = statxDirMountPath(e.Paths.SourceDirectory)
	if err != nil {
		t.Fatal(err)
	}
	const runnerRoot = "runner-root"
	if err := os.Mkdir(filepath.Join(e.Paths.SourceDirectory, runnerRoot), 0700); err != nil {
		t.Fatal(err)
	}
	original.PreStart.Root, err = remotedisktelemetry.ObserveGuardedDirRoot(t.Context(), e.Paths, runnerRoot, a)
	if err != nil {
		t.Fatal(err)
	}
	e.Allocation, original.PreStart.Allocation = a, a
	if !original.Valid() {
		t.Fatal("physical withdrawal fixture does not match its original identity")
	}
	if !remotedisktelemetry.VerifyGuardedDirSource(t.Context(), a, e.Paths) {
		t.Fatal("cannot verify the original source mount from a service lifetime context")
	}
	if !remotedisktelemetry.VerifyGuardedDirRoot(t.Context(), e.Paths, runnerRoot, original.PreStart) {
		t.Fatal("cannot verify the original runner root from a service lifetime context")
	}
	mount, err := os.Open(e.Paths.SourceDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer mount.Close()
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{71}, ed25519.SeedSize))
	enforcer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{72}, ed25519.SeedSize))
	withdraw := func() error {
		req := testRequest(e, original, owner, enforcer)
		now := time.Now()
		process, err := nativeidentity.VerifyDirProcessRetirement(req.Process, original, nativeidentity.DirRetirementTrust{
			OwnerKey: owner.Public().(ed25519.PublicKey), Challenge: req.Challenge, DeleteClaim: req.DeleteClaim, DeleteID: req.DeleteID,
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		exclusion, err := nativeidentity.VerifyDirExclusionWithGeneration(req.Exclusion, enforcer.Public().(ed25519.PublicKey), e.PolicySHA256, 0, req.Challenge, now)
		if err != nil {
			t.Fatal(err)
		}
		return remotedisktelemetry.WithdrawGuardedDirAllocationWithFence(t.Context(), original, e.Paths, process, exclusion,
			func(context.Context) error { return nil })
	}
	if err := withdraw(); !errors.Is(err, remotedisktelemetry.ErrGuardedDirBusy) {
		t.Fatalf("the open original export must hold: %v", err)
	}
	if err := mount.Close(); err != nil {
		t.Fatal(err)
	}
	if err := withdraw(); err != nil {
		t.Fatalf("retire original after export closes: %v", err)
	}
	if err := withdraw(); !errors.Is(err, remotedisktelemetry.ErrGuardedDirIdentityMismatch) {
		t.Fatalf("an absent file or loop cannot attest a second withdrawal: %v", err)
	}
}
