//go:build linux && garm_disposable_protected_marker

package protectedinit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"golang.org/x/sys/unix"
)

// verifiedMarkerFixtureInput must come from the original approved disposable
// fixture: its held mount namespace and runtime descriptors plus separate
// authenticated original launch pin. It is not approval, an enrollment
// constructor, or a way to derive expected pins from the guest's own files.
type verifiedMarkerFixtureInput struct {
	run, mountNamespace *os.File
	parent              runtimeMarkerOwner
	manifestSHA256      string
}

// bootstrapRuntimeMarkerForQualification is only compiled into opt-in tests.
// It never calls Boot, starts a listener, or repairs a mount/network. A real
// harness can call normal Boot separately only if this stage succeeds, so all
// ordinary Boot gates remain authoritative and are rechecked from scratch.
func bootstrapRuntimeMarkerForQualification(ctx context.Context, in verifiedMarkerFixtureInput) error {
	if ctx == nil || ctx.Err() != nil || os.Getpid() != 1 || os.Geteuid() != 0 ||
		in.run == nil || in.mountNamespace == nil || in.parent.UID != 0 || in.parent.GID != 0 ||
		in.parent.Inode == 0 || in.parent.MountID == 0 || !protectedboot.ValidHash(in.manifestSHA256) ||
		in.manifestSHA256 == strings.Repeat("0", 64) || !currentQualificationRuntime(in) {
		return ErrRefused
	}
	raw, err := privateBytes(protectedboot.ManifestPath, 1<<20)
	if err != nil || protectedboot.Hash(raw) != in.manifestSHA256 {
		return ErrRefused
	}
	jit, err := privateBytes(protectedboot.JITPath, 1<<20)
	if err != nil {
		return ErrRefused
	}
	manifest, payload, err := parseBoot(raw, jit)
	if err != nil || !selfMatches(payload.Image) {
		return ErrRefused
	}
	if _, err := preparedRunnerID(jit, manifest.RunnerName); err != nil || !networkPrepared() {
		return ErrRefused
	}
	// Do not write the runtime marker if the independent image marker or
	// original journal precondition already contradicts regular Boot.
	staticMarker, err := rootFile(filepath.Join(ProtectedJournalParent, runtimeMarkerName), false)
	if err != nil {
		return ErrRefused
	}
	staticMarker.Close()
	if _, err := os.Lstat(filepath.Join(ProtectedJournalParent, manifest.ResourceID)); !os.IsNotExist(err) {
		return ErrRefused
	}
	if ctx.Err() != nil || !currentQualificationRuntime(in) || createRuntimeMarkerPreview(in.run, in.parent) != nil {
		return ErrRefused
	}
	marker, err := rootFile("/run/"+runtimeMarkerDir+"/"+runtimeMarkerName, false)
	if err != nil {
		return ErrRefused
	}
	defer marker.Close()
	st, mnt, err := runtimeMarkerFDIdentity(int(marker.Fd()))
	if err != nil || mnt != in.parent.MountID || uint64(st.Dev) != in.parent.Device ||
		st.Uid != 0 || st.Gid != 0 || st.Mode&07777 != 0444 || st.Size != 0 || st.Nlink != 1 ||
		!currentQualificationRuntime(in) || ctx.Err() != nil {
		// Existing helper consumed the one fixed child. Never unlink or retry.
		return ErrRefused
	}
	return nil
}

func currentQualificationRuntime(in verifiedMarkerFixtureInput) bool {
	if in.run == nil || in.mountNamespace == nil {
		return false
	}
	// Verify the exact current guest mount namespace against its held pin.
	nsp, err := in.mountNamespace.Stat()
	if err != nil {
		return false
	}
	ns, err := os.Stat("/proc/self/ns/mnt")
	if err != nil || !os.SameFile(nsp, ns) {
		return false
	}
	pinned, pinMount, err := runtimeMarkerFDIdentity(int(in.run.Fd()))
	if err != nil || pinMount != in.parent.MountID || uint64(pinned.Ino) != in.parent.Inode ||
		uint64(pinned.Dev) != in.parent.Device || pinned.Uid != 0 || pinned.Gid != 0 || pinned.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(int(in.run.Fd()), &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
		return false
	}
	// A safe tmpdir or inherited root filesystem is not guest /run.
	run, err := unix.Open("/run", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(run)
	actual, actualMount, err := runtimeMarkerFDIdentity(run)
	if err != nil || actualMount != pinMount || actual.Dev != pinned.Dev || actual.Ino != pinned.Ino ||
		actual.Uid != 0 || actual.Gid != 0 || actual.Mode&07022 != 0 {
		return false
	}
	root, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(root)
	_, rootMount, err := runtimeMarkerFDIdentity(root)
	return err == nil && rootMount != pinMount
}

func TestQualificationRuntimeMarkerRefusesMissingOrWrongProofWithoutWriting(t *testing.T) {
	run, parent, path := previewTempRuntime(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		ctx context.Context
		in  verifiedMarkerFixtureInput
	}{
		{context.Background(), verifiedMarkerFixtureInput{}},
		{context.Background(), verifiedMarkerFixtureInput{run: run, parent: parent}},
		{ctx, verifiedMarkerFixtureInput{run: run, parent: parent, manifestSHA256: strings.Repeat("f", 64)}},
	} {
		if err := bootstrapRuntimeMarkerForQualification(tc.ctx, tc.in); err != ErrRefused {
			t.Fatal("missing fixture proof accepted", err)
		}
		if _, err := os.Lstat(filepath.Join(path, runtimeMarkerDir)); !os.IsNotExist(err) {
			t.Fatal("missing proof caused a marker write", err)
		}
	}
}

func TestQualificationRuntimeMarkerRejectsRealWrongRuntimeHandle(t *testing.T) {
	run, parent, path := previewTempRuntime(t)
	namespace, err := os.Open("/proc/self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	defer namespace.Close()
	in := verifiedMarkerFixtureInput{run: run, mountNamespace: namespace, parent: parent}
	if currentQualificationRuntime(in) {
		t.Fatal("real unrelated dirfd was accepted as fixed guest runtime")
	}
	if _, err := os.Lstat(filepath.Join(path, runtimeMarkerDir)); !os.IsNotExist(err) {
		t.Fatal("runtime readback mutated wrong path", err)
	}
}
