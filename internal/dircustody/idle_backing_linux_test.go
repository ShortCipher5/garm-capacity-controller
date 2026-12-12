//go:build linux

package dircustody

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

func idleFixture(t *testing.T) (HostGenerationSpec, string, idleEffects, *fakeAllocWorld) {
	t.Helper()
	root := allocTempRoot(t)
	in := testHostGeneration(t, root)
	in.Storage.StorageLayout = nativeidentity.DirCapsuleLayout
	in.Platform.Boundary = PlatformBoundaryName
	in.Platform.DaemonDevicePin.CgroupPath = filepath.Join(root, "fixture-cgroup")
	in.StateDirectory = filepath.Join(root, "state")
	in.HandoffDirectory = filepath.Join(root, "handoff")
	if err := os.Mkdir(in.StateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	in.Onboarding = OnboardingConfig{Host: in.Storage.Host, BackingDirectory: in.Storage.BackingDirectory, MinFreeBytes: 1}
	w := newFakeWorld(in.Storage)
	fx := idleEffects{w.effects(), func(nativeidentity.DirMount, int) error { return nil }}
	create := fx.createFile
	// Use disposable files with a fixture superblock. Never invoke mkfs,
	// probe the host's loops or mount any filesystem in this suite.
	fx.createFile = func(ctx context.Context, dir int, name string, size uint64, uuid string, s AllocateSpec) (int, nativeidentity.DirMount, error) {
		fd, m, err := create(ctx, dir, name, size, uuid, s)
		if err != nil {
			return fd, m, err
		}
		var header [120]byte
		header[56], header[57] = 0x53, 0xef
		if _, err := hex.Decode(header[104:], []byte(compactAllocUUID(uuid))); err != nil {
			t.Fatal(err)
		}
		if n, err := unix.Pwrite(fd, header[:], 1024); n != len(header) || err != nil {
			t.Fatal(err)
		}
		return fd, m, nil
	}
	return in, strings.Repeat("7", 64), fx, w
}

func transferFixture(t *testing.T, in HostGenerationSpec, id, digest string, fx idleEffects) (*idleReady, error) {
	t.Helper()
	parent, err := lockDirectory(in.StateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	_, r, err := idleLocked(t.Context(), parent, in, id, digest, idleTransfer, fx)
	return r, err
}

func TestIdleBackingExactHandoffResumesWithoutFormatting(t *testing.T) {
	in, id, fx, w := idleFixture(t)
	ctx := t.Context()
	if got, err := runIdle(ctx, in, id, "", idleRecover, fx); err == nil || got != "" {
		t.Fatal("recovery created preparation")
	}
	digest, err := runIdle(ctx, in, id, "", idlePrepare, fx)
	if err != nil || !validHash(digest) {
		t.Fatal(err)
	}
	for _, action := range []idleAction{idleRecover, idlePrepare} {
		if replay, err := runIdle(ctx, in, id, "", action, fx); err != nil || replay != digest {
			t.Fatalf("lost ack %s %v", replay, err)
		}
	}
	if w.count("create") != 1 || w.count("adopt") != 0 || w.loopBound || w.mounted || w.dmPresent {
		t.Fatal(w.calls)
	}
	if _, err := os.Stat(filepath.Join(in.StateDirectory, in.Storage.AllocationID)); !os.IsNotExist(err) {
		t.Fatal("unexpected native birth")
	}
	if _, err := runIdle(ctx, in, strings.Repeat("8", 64), "", idlePrepare, fx); err == nil {
		t.Fatal("second simultaneous preparation")
	}
	if _, err := PrepareHostGeneration(ctx, in); !errors.Is(err, ErrHeld) {
		t.Fatal("ordinary birth bypass", err)
	}
	if _, err := transferFixture(t, in, id, strings.Repeat("6", 64), fx); err == nil {
		t.Fatal("wrong digest transferred")
	}
	r, err := transferFixture(t, in, id, digest, fx)
	if err != nil || r.digest() != digest {
		t.Fatal(err)
	}
	if _, err := runIdle(ctx, in, id, digest, idleWithdraw, fx); err == nil {
		t.Fatal("consumed image withdrawn")
	}
	if _, err := runIdle(ctx, in, id, "", idleRecover, fx); err == nil {
		t.Fatal("consumed image re-offered")
	}
	if _, err := transferFixture(t, in, id, digest, fx); err != nil {
		t.Fatal("handoff restart", err)
	}
	w.fail["bind"] = ErrHeld
	if _, err := allocateLaneStorageWithBacking(ctx, in.Storage, 1, fx.allocEffects, r); err == nil {
		t.Fatal("lost bind failure")
	}
	delete(w.fail, "bind")
	for range 2 {
		a, err := allocateLaneStorageWithBacking(ctx, in.Storage, 1, fx.allocEffects, r)
		if err != nil || a.Allocation.BackingFile != r.File || a.Allocation.FilesystemUUID != r.Intent.UUID || a.Allocation.ID != in.Storage.AllocationID {
			t.Fatalf("did not use original image %+v %v", a, err)
		}
	}
	if w.count("create") != 1 || w.count("adopt") != 0 || !w.loopBound || !w.mounted {
		t.Fatal(w.calls)
	}
}

func TestIdleBackingPositiveWithdrawalAndSameEpochReuse(t *testing.T) {
	in, id, fx, w := idleFixture(t)
	ctx := t.Context()
	digest, err := runIdle(ctx, in, id, "", idlePrepare, fx)
	if err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{"", strings.Repeat("3", 64)} {
		if _, err := runIdle(ctx, in, id, wrong, idleWithdraw, fx); err == nil {
			t.Fatal("wrong receipt")
		}
	}
	w.loopBound = true
	if _, err := runIdle(ctx, in, id, digest, idleWithdraw, fx); err == nil {
		t.Fatal("surviving loop")
	}
	w.loopBound = false
	fx.references = func(nativeidentity.DirMount, int) error { return ErrHeld }
	if _, err := runIdle(ctx, in, id, digest, idleWithdraw, fx); err == nil {
		t.Fatal("unknown references")
	}
	var pre, post bool
	fx.references = func(m nativeidentity.DirMount, fd int) error {
		if !m.Valid() {
			t.Fatal("unbound scan")
		}
		if fd < 0 {
			post = true
		} else {
			pre = true
		}
		return nil
	}
	receipt, err := runIdle(ctx, in, id, digest, idleWithdraw, fx)
	if err != nil || !validHash(receipt) || receipt == digest || !pre || !post {
		t.Fatalf("withdraw %s %v pre=%v post=%v", receipt, err, pre, post)
	}
	if _, err := runIdle(ctx, in, id, "", idlePrepare, fx); err == nil {
		t.Fatal("recreated spent image")
	}
	next := strings.Repeat("9", 64)
	d, err := runIdle(ctx, in, next, "", idlePrepare, fx)
	if err != nil || d == digest {
		t.Fatal("epoch should remain available", err)
	}
	if again, err := runIdle(ctx, in, id, digest, idleWithdraw, fx); err != nil || again != receipt {
		t.Fatal("withdraw replay", err)
	}
	if again, err := runIdle(ctx, in, next, "", idleRecover, fx); err != nil || again != d {
		t.Fatal("sibling disturbed", err)
	}
}

func TestIdleBackingSealNeverStarted(t *testing.T) {
	in, id, fx, w := idleFixture(t)
	receipt, err := runIdle(t.Context(), in, id, "", idleWithdraw, fx)
	if !validHash(receipt) || err != nil {
		t.Fatal(err)
	}
	if replay, err := runIdle(t.Context(), in, id, "", idleWithdraw, fx); replay != receipt || err != nil {
		t.Fatal(err)
	}
	if _, err := runIdle(t.Context(), in, id, "", idlePrepare, fx); err == nil || w.count("create") != 0 {
		t.Fatal("delayed request passed terminal exclusion")
	}
}

func TestIdleBackingAmbiguityRemainsHeld(t *testing.T) {
	for _, scenario := range []string{"missing", "foreign", "alias", "boot", "floor", "epoch", "size", "loop-scan", "uuid", "failed-attempt", "post-unlink", "lost-receipt"} {
		t.Run(scenario, func(t *testing.T) {
			in, id, fx, w := idleFixture(t)
			ctx := t.Context()
			if scenario == "failed-attempt" {
				w.fail["create"] = ErrHeld
			}
			digest, err := runIdle(ctx, in, id, "", idlePrepare, fx)
			if scenario == "failed-attempt" {
				if err == nil {
					t.Fatal("creation should fail")
				}
				delete(w.fail, "create")
			} else if err != nil {
				t.Fatal(err)
			}
			image := filepath.Join(in.Storage.BackingDirectory, "idle-"+id+".img")
			switch scenario {
			case "missing":
				if err := os.Remove(image); err != nil {
					t.Fatal(err)
				}
			case "foreign":
				raw, err := os.ReadFile(image)
				if err != nil {
					t.Fatal(err)
				}
				if os.Rename(image, image+".old") != nil || os.WriteFile(image, raw, 0600) != nil {
					t.Fatal("replace fixture")
				}
			case "alias":
				if err := os.Link(image, image+".link"); err != nil {
					t.Fatal(err)
				}
			case "boot":
				w.bootID = "55555555-5555-4555-8555-555555555555"
			case "epoch":
				in.Epoch++
				in.PreviousSHA256 = strings.Repeat("6", 64)
			case "floor":
				in.Onboarding.MinFreeBytes++
			case "size":
				in.Storage.AllocatedBytes *= 2
			case "loop-scan":
				w.fail["findbound"] = ErrHeld
			case "uuid":
				f, err := os.OpenFile(image, os.O_RDWR, 0600)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.WriteAt(make([]byte, 16), 1128); err != nil {
					t.Fatal(err)
				}
				f.Close()
			case "post-unlink":
				fx.references = func(_ nativeidentity.DirMount, fd int) error {
					if fd < 0 {
						return ErrHeld
					}
					return nil
				}
			case "lost-receipt":
				journalWriteGate = func(name string) error {
					if strings.HasSuffix(name, "-spent.json") {
						return ErrHeld
					}
					return nil
				}
				defer func() { journalWriteGate = nil }()
			}
			for range 2 {
				if got, err := runIdle(ctx, in, id, digest, idleWithdraw, fx); err == nil || got != "" {
					t.Fatal("released ambiguous backing")
				}
				journalWriteGate = nil
			}
			if _, err := runIdle(ctx, in, id, "", idlePrepare, fx); err == nil || w.count("create") != 1 {
				t.Fatal("reformatted ambiguous object", w.calls)
			}
			if _, err := transferFixture(t, in, id, digest, fx); err == nil {
				t.Fatal("ambiguous transfer")
			}
		})
	}
}

func TestIdleBackingFloorCommissionAndTerminalExclusion(t *testing.T) {
	in, id, fx, w := idleFixture(t)
	ctx := t.Context()
	for _, change := range []func(*HostGenerationSpec){
		func(s *HostGenerationSpec) { s.Onboarding.MinFreeBytes = ^uint64(0) },
		func(s *HostGenerationSpec) { s.Onboarding.Host = "other" },
		func(s *HostGenerationSpec) { s.Platform.Boundary = "" },
		func(s *HostGenerationSpec) { s.Storage.MKFSSHA256 = strings.Repeat("3", 64) },
		func(s *HostGenerationSpec) { s.Epoch = 2 },
	} {
		bad := in
		change(&bad)
		if _, err := runIdle(ctx, bad, id, "", idlePrepare, fx); err == nil {
			t.Fatal("uncommissioned or underfunded preparation")
		}
	}
	lock, err := lockDirectory(in.Storage.BackingDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runIdle(ctx, in, id, "", idlePrepare, fx); err == nil {
		t.Fatal("bypassed host backing lock")
	}
	lock.Close()
	if w.count("create") != 0 {
		t.Fatal("reached formatter before checks")
	}
	// A failed terminal write cannot return a no-effect receipt.
	journalWriteGate = func(name string) error { return ErrHeld }
	defer func() { journalWriteGate = nil }()
	if d, err := runIdle(ctx, in, id, "", idleWithdraw, fx); err == nil || d != "" {
		t.Fatal("unrecorded seal issued")
	}
	journalWriteGate = nil
	if d, err := runIdle(ctx, in, id, "", idleWithdraw, fx); err != nil || !validHash(d) {
		t.Fatal("seal should be retryable")
	}
}

func TestIdleBackingCrashAtClaimAndAfterRename(t *testing.T) {
	in, id, fx, w := idleFixture(t)
	d, err := runIdle(t.Context(), in, id, "", idlePrepare, fx)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := lockDirectory(in.StateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRecord(parent, "idle-"+id+"-claim.json", canonical(d)); err != nil {
		t.Fatal(err)
	}
	parent.Close()
	if _, err := runIdle(t.Context(), in, id, d, idleWithdraw, fx); err == nil {
		t.Fatal("withdrawal won after claim")
	}
	r, err := transferFixture(t, in, id, d, fx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(in.Storage.BackingDirectory, in.Storage.AllocationID+".img")); err != nil {
		t.Fatal(err)
	}
	if _, err := transferFixture(t, in, id, d, fx); err == nil {
		t.Fatal("accepted a missing handoff")
	}
	if _, err := allocateLaneStorageWithBacking(t.Context(), in.Storage, 1, fx.allocEffects, r); err == nil || w.count("create") != 1 || w.loopBound {
		t.Fatal("missing prepared image fell back to new allocation")
	}
}

func TestCancellationSealsPreparationBeforeOrAfterLostReceipt(t *testing.T) {
	for _, started := range []bool{true, false} {
		in, id, fx, _ := idleFixture(t)
		ctx := t.Context()
		if started {
			if _, err := runIdle(ctx, in, id, "", idlePrepare, fx); err != nil {
				t.Fatal(err)
			}
		}
		receipt, err := runIdle(ctx, in, id, "", idleCancel, fx)
		if err != nil || !validHash(receipt) {
			t.Fatal("cancellation", err)
		}
		if repeated, err := runIdle(ctx, in, id, "", idleCancel, fx); err != nil || repeated != receipt {
			t.Fatal("replay", err)
		}
		if _, err := runIdle(ctx, in, id, "", idlePrepare, fx); err == nil {
			t.Fatal("late prepare after cancellation")
		}
	}
	in, id, fx, _ := idleFixture(t)
	if _, err := runIdle(t.Context(), in, id, "", idlePrepare, fx); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(in.Storage.BackingDirectory, "idle-"+id+".img")); err != nil {
		t.Fatal(err)
	}
	if _, err := runIdle(t.Context(), in, id, "", idleCancel, fx); err == nil {
		t.Fatal("missing file released charge")
	}
}
