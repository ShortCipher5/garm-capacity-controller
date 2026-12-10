package remotedisktelemetry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

func (p GuardedDirPaths) Digest() string {
	data, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	hash := sha256.Sum256(append([]byte("garm-guarded-dir-paths/v1\x00"), data...))
	return hex.EncodeToString(hash[:])
}

// WithdrawGuardedDirAllocation requires enforceable exclusive installed
// custody and a spent durable physical retirement attempt. Any error after
// entry is ambiguous; the caller must never run the syscall chain again.
func WithdrawGuardedDirAllocation(ctx context.Context, original nativeidentity.DirIncarnation, paths GuardedDirPaths,
	process nativeidentity.DirProcessRetirement, exclusion nativeidentity.DirExclusion) error {
	return WithdrawGuardedDirAllocationWithFence(ctx, original, paths, process, exclusion, nil)
}

// WithdrawGuardedDirAllocationWithFence executes the physical withdrawal
// syscall chain while invoking verifyFence (when non-nil) immediately before
// every destructive kernel operation (Unmount, LOOP_CLR_FD, LOOP_CTL_REMOVE,
// Unlinkat) and after final sync. A failed fence verification halts further
// syscalls and leaves the caller in an ambiguous/held state.
func WithdrawGuardedDirAllocationWithFence(ctx context.Context, original nativeidentity.DirIncarnation, paths GuardedDirPaths,
	process nativeidentity.DirProcessRetirement, exclusion nativeidentity.DirExclusion,
	verifyFence func(context.Context) error) error {
	if ctx == nil || ctx.Err() != nil || !original.Valid() ||
		filepath.Dir(paths.BackingFile) != paths.BackingDirectory || !exclusion.CoversRetirement(original, paths.Digest(), process, time.Now()) {
		return ErrGuardedDirObservation
	}
	a := original.PreStart.Allocation
	current := func() bool {
		if ctx.Err() != nil || !exclusion.CoversRetirement(original, paths.Digest(), process, time.Now()) {
			return false
		}
		if verifyFence != nil && verifyFence(ctx) != nil {
			return false
		}
		return true
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	outer, err := readGuardedDirPath(paths.BackingDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer outer.Close()
	var parent unix.Stat_t
	dir := int(outer.Fd())
	if unix.Fstat(dir, &parent) != nil || parent.Uid != 0 || parent.Gid != 0 || parent.Mode&0o077 != 0 {
		return ErrGuardedDirObservation
	}
	name := filepath.Base(paths.BackingFile)
	file, err := openGuardedDir(dir, name, unix.O_RDWR, unix.RESOLVE_BENEATH|unix.RESOLVE_NO_XDEV)
	if err != nil {
		return err
	}
	defer file.Close()
	loop, err := readGuardedDirPath(fmt.Sprintf("/dev/loop%d", a.LoopIndex), unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer loop.Close()
	control, err := readGuardedDirPath("/dev/loop-control", unix.O_RDWR)
	if err != nil {
		return err
	}
	defer control.Close()
	var device unix.Stat_t
	if unix.Fstat(int(control.Fd()), &device) != nil || device.Mode&unix.S_IFMT != unix.S_IFCHR ||
		device.Uid != 0 || device.Mode&0o077 != 0 || unix.Major(uint64(device.Rdev)) != 10 || unix.Minor(uint64(device.Rdev)) != 237 {
		return ErrGuardedDirObservation
	}
	inner, err := readGuardedDirPath(paths.SourceDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	innerMatched := currentLocalDirectoryMount(ctx, inner, guardedDirMountReview(a, a.SourceDirectory, true))
	if inner.Close() != nil || !innerMatched || !currentLocalDirectoryMount(ctx, outer, guardedDirMountReview(a, a.BackingDirectory, false)) ||
		!currentGuardedDirNames(outer, paths, a) || !readGuardedBacking(int(file.Fd()), a) || !readGuardedLoop(int(loop.Fd()), a) {
		return ErrGuardedDirIdentityMismatch
	}
	if a.DeviceMapper.Present() {
		if err := VerifyGuardedDirDM(a.DeviceMapper, a.LoopIndex); err != nil {
			return err
		}
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	// The commissioned fence protects the exact pathname between statx and
	// unmount and the device index through removal. Never detach or force.
	if err := unix.Unmount(paths.SourceDirectory, unix.UMOUNT_NOFOLLOW); err != nil {
		if errors.Is(err, unix.EBUSY) {
			return ErrGuardedDirBusy
		}
		return ErrGuardedDirObservation
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	if a.DeviceMapper.Present() {
		if err := RemoveGuardedDirDM(a.DeviceMapper, current); err != nil {
			return err
		}
	}
	if !readGuardedLoop(int(loop.Fd()), a) {
		return ErrGuardedDirIdentityMismatch
	}
	if err := unix.IoctlSetInt(int(loop.Fd()), unix.LOOP_CLR_FD, 0); err != nil {
		if errors.Is(err, unix.EBUSY) {
			return ErrGuardedDirBusy
		}
		return ErrGuardedDirObservation
	}
	if loop.Close() != nil || !current() {
		return ErrGuardedDirFenceLost
	}
	// LOOP_CLR_FD is deferred. Only positive removal of the original now
	// unbound, zero-opener object may advance under this exclusion contract.
	if err := unix.IoctlSetInt(int(control.Fd()), unix.LOOP_CTL_REMOVE, int(a.LoopIndex)); err != nil {
		if errors.Is(err, unix.EBUSY) {
			return ErrGuardedDirBusy
		}
		return ErrGuardedDirObservation
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	if err := unlinkGuardedDirBacking(dir, name, int(file.Fd()), a, current); err != nil {
		return err
	}
	if file.Close() != nil || outer.Sync() != nil {
		return ErrGuardedDirObservation
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	// Positive post-retirement unreachability proof: the backing filename must
	// now return ENOENT and the source directory must no longer be the enrolled mount.
	if _, openErr := unix.Openat2(dir, name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}); !errors.Is(openErr, unix.ENOENT) {
		return ErrGuardedDirUnreclaimed
	}
	if VerifyGuardedDirSource(ctx, a, paths) {
		return ErrGuardedDirUnreclaimed
	}
	return nil
}

func unlinkGuardedDirBacking(dir int, name string, fd int, a nativeidentity.DirAllocation, current func() bool) error {
	// Continuous lifetime exclusion for confined actors comes from the
	// commissioned platform boundary. Immediately before unlink, corroborate
	// retirement with: single link (checked by readGuardedBacking), no competing
	// ordinary open/mapping (write lease), no surviving descriptor or file
	// mapping in any other host process (/proc/<pid>/{fd,maps} scan, failing
	// closed on unreadable or incomplete metadata), then unlink, link count
	// zero, and the retiring custodian's own final close while the platform
	// fence stays live through final sync.
	if !readGuardedBacking(fd, a) {
		return ErrGuardedDirIdentityMismatch
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EBUSY) {
			return ErrGuardedDirBusy
		}
		return ErrGuardedDirObservation
	}
	leaseCurrent := func() bool {
		kind, err := unix.FcntlInt(uintptr(fd), unix.F_GETLEASE, 0)
		return err == nil && kind == unix.F_WRLCK
	}
	nameFD, err := openGuardedDir(dir, name, unix.O_PATH, unix.RESOLVE_BENEATH|unix.RESOLVE_NO_XDEV)
	if err != nil {
		return ErrGuardedDirIdentityMismatch
	}
	match := observedDirMount(int(nameFD.Fd()), a.BackingFile, unix.S_IFREG)
	if nameFD.Close() != nil || !match {
		return ErrGuardedDirIdentityMismatch
	}
	if !leaseCurrent() {
		return ErrGuardedDirBusy
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	if err := verifyNoSurvivingBackingReferences(defaultProcRoot, os.Getpid(), a.BackingFile); err != nil {
		return err
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	if err := unix.Unlinkat(dir, name, 0); err != nil {
		if errors.Is(err, unix.EBUSY) {
			return ErrGuardedDirBusy
		}
		return ErrGuardedDirObservation
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Nlink != 0 {
		return ErrGuardedDirUnreclaimed
	}
	if !leaseCurrent() {
		return ErrGuardedDirBusy
	}
	return nil
}

// VerifyGuardedDirSource checks only the exact mounted source. Native owners
// do not open the backing inode or loop device. Those checks belong to the
// separate storage custody and headroom observers.
func VerifyGuardedDirSource(ctx context.Context, a nativeidentity.DirAllocation, paths GuardedDirPaths) bool {
	if !a.Valid() {
		return false
	}
	dir, err := readGuardedDirPath(paths.SourceDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	defer dir.Close()
	return currentLocalDirectoryMount(ctx, dir, guardedDirMountReview(a, a.SourceDirectory, true))
}

// VerifyGuardedDirRoot corroborates the original CREATE root under the scoped
// storage mount. It cannot adopt names or independently attest Incus CREATE.
func VerifyGuardedDirRoot(ctx context.Context, paths GuardedDirPaths, relative string, preStart nativeidentity.DirPreStart) bool {
	if !preStart.Valid() || !filepath.IsLocal(relative) || relative == "." || filepath.Clean(relative) != relative {
		return false
	}
	inner, err := readGuardedDirPath(paths.SourceDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	defer inner.Close()
	root, err := openGuardedDir(int(inner.Fd()), relative, unix.O_PATH|unix.O_DIRECTORY, unix.RESOLVE_BENEATH|unix.RESOLVE_NO_XDEV)
	if err != nil {
		return false
	}
	defer root.Close()
	a := preStart.Allocation
	return currentLocalDirectoryMount(ctx, inner, guardedDirMountReview(a, a.SourceDirectory, true)) &&
		observedDirMount(int(root.Fd()), preStart.Root, unix.S_IFDIR)
}

// ObserveGuardedDirRoot records the first exact root after an authenticated
// native CREATE result. The caller provides a compiled path beneath the enrolled
// private pool. It never searches by name or tries a different mount.
func ObserveGuardedDirRoot(ctx context.Context, paths GuardedDirPaths, relative string, a nativeidentity.DirAllocation) (nativeidentity.DirMount, error) {
	var zero nativeidentity.DirMount
	if !a.Valid() || !filepath.IsLocal(relative) || relative == "." || filepath.Clean(relative) != relative {
		return zero, ErrGuardedDirObservation
	}
	inner, err := readGuardedDirPath(paths.SourceDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return zero, err
	}
	defer inner.Close()
	root, err := openGuardedDir(int(inner.Fd()), relative, unix.O_PATH|unix.O_DIRECTORY, unix.RESOLVE_BENEATH|unix.RESOLVE_NO_XDEV)
	if err != nil {
		return zero, err
	}
	defer root.Close()
	var st unix.Statx_t
	const required = unix.STATX_INO | unix.STATX_MNT_ID_UNIQUE | unix.STATX_TYPE
	if !currentLocalDirectoryMount(ctx, inner, guardedDirMountReview(a, a.SourceDirectory, true)) ||
		unix.Statx(int(root.Fd()), "", unix.AT_EMPTY_PATH, required, &st) != nil || st.Mask&required != required ||
		st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mnt_id != a.SourceDirectory.MountID ||
		st.Dev_major != a.SourceDirectory.DeviceMajor || st.Dev_minor != a.SourceDirectory.DeviceMinor ||
		st.Ino == 0 || st.Ino == a.SourceDirectory.Inode {
		return zero, ErrGuardedDirObservation
	}
	return nativeidentity.DirMount{MountID: st.Mnt_id, Inode: st.Ino, DeviceMajor: st.Dev_major, DeviceMinor: st.Dev_minor}, nil
}
