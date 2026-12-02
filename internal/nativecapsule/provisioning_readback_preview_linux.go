//go:build linux

package nativecapsule

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const (
	provisioningStampMaxBytes = 1024
	provisioningPathRules     = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV
)

// verifyOriginalProvisioningPreview is not wired to any runtime path. The
// caller must already hold the original root-owned birth directory and its
// independently verified parent, and derive expectedPlan from the reviewed
// canonical plan, never from either journal file. The check neither enrolls
// an owner nor recovers provenance after process or descriptor loss.
func verifyOriginalProvisioningPreview(ctx context.Context, parent, original *os.File, birth, expectedPlan string) error {
	return readAnchoredProvisioning(ctx, parent, original, birth, expectedPlan, 0, 0)
}

func readAnchoredProvisioning(ctx context.Context, parent, original *os.File, birth, expectedPlan string, uid, gid uint32) error {
	if ctx == nil || ctx.Err() != nil || parent == nil || original == nil || !hash(birth) || !hash(expectedPlan) {
		return ErrCapsule
	}
	parentFD, err := dupProvisioningDescriptor(parent)
	if err != nil {
		return ErrCapsule
	}
	defer unix.Close(parentFD)
	originalFD, err := dupProvisioningDescriptor(original)
	if err != nil {
		return ErrCapsule
	}
	defer unix.Close(originalFD)
	pinnedParent, ok := readProvisioningIdentity(parentFD, uid, gid, unix.S_IFDIR, 0700)
	if !ok {
		return ErrCapsule
	}
	pinnedBirth, ok := readProvisioningIdentity(originalFD, uid, gid, unix.S_IFDIR, 0700)
	if !ok || pinnedParent.mount != pinnedBirth.mount || pinnedParent.st.Dev != pinnedBirth.st.Dev || pinnedParent.st.Ino == pinnedBirth.st.Ino {
		return ErrCapsule
	}
	checkDirectory := func() bool {
		if ctx.Err() != nil {
			return false
		}
		current, ok := readProvisioningIdentity(parentFD, uid, gid, unix.S_IFDIR, 0700)
		if !ok || !sameProvisioningDirectory(current, pinnedParent) {
			return false
		}
		current, ok = readProvisioningIdentity(originalFD, uid, gid, unix.S_IFDIR, 0700)
		if !ok || !sameProvisioningDirectory(current, pinnedBirth) {
			return false
		}
		lookup, e := openProvisioningAt(parentFD, birth, unix.O_PATH|unix.O_DIRECTORY)
		if e != nil {
			return false
		}
		defer unix.Close(lookup)
		current, ok = readProvisioningIdentity(lookup, uid, gid, unix.S_IFDIR, 0700)
		return ok && sameProvisioningDirectory(current, pinnedBirth)
	}
	if !checkDirectory() {
		return ErrCapsule
	}
	want, err := json.Marshal(provisioningRecord{Version: 1, BirthID: birth, Digest: expectedPlan})
	if err != nil {
		return ErrCapsule
	}
	attempt, err := openProvisioningStamp(ctx, originalFD, "provision-attempt.json", want, pinnedBirth.mount, uid, gid)
	if err != nil {
		return err
	}
	defer attempt.file.Close()
	complete, err := openProvisioningStamp(ctx, originalFD, "provision-complete.json", want, pinnedBirth.mount, uid, gid)
	if err != nil {
		return err
	}
	defer complete.file.Close()
	if sameProvisioningNode(attempt.id, complete.id) {
		return ErrCapsule
	}
	// Observe both entries again after opening both files and re-check the
	// original path attachment. This does not attest continuous custody on
	// host/root replacement or provide a lease beyond this synchronous read.
	for _, p := range []openedProvisioningStamp{attempt, complete} {
		if ctx.Err() != nil || !p.current(originalFD, uid, gid) {
			return ErrCapsule
		}
	}
	if !checkDirectory() || ctx.Err() != nil {
		return ErrCapsule
	}
	return nil
}

type provisioningIdentity struct {
	st    unix.Stat_t
	mount uint64
}

func readProvisioningIdentity(fd int, uid, gid uint32, kind uint32, permissions uint32) (provisioningIdentity, bool) {
	var out provisioningIdentity
	var mount unix.Statx_t
	if unix.Fstat(fd, &out.st) != nil || out.st.Mode&unix.S_IFMT != kind || out.st.Mode&07777 != permissions ||
		out.st.Uid != uid || out.st.Gid != gid || out.st.Nlink == 0 ||
		unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID|unix.STATX_INO, &mount) != nil ||
		mount.Mask&(unix.STATX_MNT_ID|unix.STATX_INO) != (unix.STATX_MNT_ID|unix.STATX_INO) ||
		mount.Mnt_id == 0 || mount.Ino != out.st.Ino {
		return provisioningIdentity{}, false
	}
	out.mount = mount.Mnt_id
	return out, true
}

func sameProvisioningNode(a, b provisioningIdentity) bool {
	return a.mount == b.mount && a.st.Dev == b.st.Dev && a.st.Ino == b.st.Ino
}

func sameProvisioningDirectory(a, b provisioningIdentity) bool {
	return sameProvisioningNode(a, b) && a.st.Nlink == b.st.Nlink && a.st.Ctim == b.st.Ctim && a.st.Mtim == b.st.Mtim
}

func sameProvisioningFile(a, b provisioningIdentity) bool {
	return sameProvisioningNode(a, b) && a.st.Size == b.st.Size && a.st.Nlink == b.st.Nlink &&
		a.st.Ctim == b.st.Ctim && a.st.Mtim == b.st.Mtim
}

func dupProvisioningDescriptor(f *os.File) (int, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return -1, ErrCapsule
	}
	fd := -1
	var dupErr error
	if err := raw.Control(func(p uintptr) { fd, dupErr = unix.FcntlInt(p, unix.F_DUPFD_CLOEXEC, 0) }); err != nil || dupErr != nil || fd < 0 {
		if fd >= 0 {
			unix.Close(fd)
		}
		return -1, ErrCapsule
	}
	return fd, nil
}

func openProvisioningAt(parent int, name string, flags int) (int, error) {
	return unix.Openat2(parent, name, &unix.OpenHow{
		Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW), Resolve: provisioningPathRules,
	})
}

type openedProvisioningStamp struct {
	file *os.File
	name string
	id   provisioningIdentity
}

func (p openedProvisioningStamp) current(parent int, uid, gid uint32) bool {
	after, ok := readProvisioningIdentity(int(p.file.Fd()), uid, gid, unix.S_IFREG, 0600)
	if !ok || !sameProvisioningFile(p.id, after) {
		return false
	}
	current, err := openProvisioningAt(parent, p.name, unix.O_PATH)
	if err != nil {
		return false
	}
	defer unix.Close(current)
	actual, ok := readProvisioningIdentity(current, uid, gid, unix.S_IFREG, 0600)
	return ok && sameProvisioningFile(p.id, actual)
}

func openProvisioningStamp(ctx context.Context, parent int, name string, want []byte, mount uint64, uid, gid uint32) (openedProvisioningStamp, error) {
	var none openedProvisioningStamp
	if ctx.Err() != nil {
		return none, ErrCapsule
	}
	locator, err := openProvisioningAt(parent, name, unix.O_PATH)
	if err != nil {
		return none, ErrCapsule
	}
	defer unix.Close(locator)
	before, ok := readProvisioningIdentity(locator, uid, gid, unix.S_IFREG, 0600)
	if !ok || before.mount != mount || before.st.Nlink != 1 || before.st.Size != int64(len(want)) || before.st.Size > provisioningStampMaxBytes {
		return none, ErrCapsule
	}
	fd, err := openProvisioningAt(parent, name, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return none, ErrCapsule
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		unix.Close(fd)
		return none, ErrCapsule
	}
	passed := false
	defer func() {
		if !passed {
			file.Close()
		}
	}()
	opened, ok := readProvisioningIdentity(fd, uid, gid, unix.S_IFREG, 0600)
	if !ok || !sameProvisioningFile(before, opened) {
		return none, ErrCapsule
	}
	b, err := io.ReadAll(io.LimitReader(file, provisioningStampMaxBytes+1))
	if err != nil || len(b) > provisioningStampMaxBytes || !bytes.Equal(b, want) || ctx.Err() != nil {
		return none, ErrCapsule
	}
	p := openedProvisioningStamp{file, name, opened}
	if !p.current(parent, uid, gid) {
		return none, ErrCapsule
	}
	passed = true
	return p, nil
}
