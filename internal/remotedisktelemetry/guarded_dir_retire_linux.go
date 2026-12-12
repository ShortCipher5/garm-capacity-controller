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

const guardedDirObservationTimeout = 2 * time.Second

func (p GuardedDirPaths) Digest() string {
	data, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	hash := sha256.Sum256(append([]byte("garm-guarded-dir-paths/v1\x00"), data...))
	return hex.EncodeToString(hash[:])
}

// WithdrawGuardedDirAllocation requires enforceable exclusive installed
// custody and a spent durable physical retirement attempt.
func WithdrawGuardedDirAllocation(ctx context.Context, original nativeidentity.DirIncarnation, paths GuardedDirPaths,
	process nativeidentity.DirProcessRetirement, exclusion nativeidentity.DirExclusion) error {
	return WithdrawGuardedDirAllocationWithFence(ctx, original, paths, process, exclusion, nil)
}

// WithdrawGuardedDirAllocationWithFence executes the physical withdrawal
// syscall chain while invoking verifyFence (when non-nil) immediately before
// every destructive kernel operation (Unmount, LOOP_CLR_FD, LOOP_CTL_REMOVE,
// Unlinkat) and after final sync. A failed fence verification halts further
// syscalls and leaves the caller in an ambiguous/held state.
//
// The original backing file, loop binding and optional device mapper must
// each be present at entry. A busy unmount or refusal to remove the exact
// mapper can be retried because all backing identities still exist. Once
// those identities change, any uncertain outcome holds the charge.
func WithdrawGuardedDirAllocationWithFence(ctx context.Context, original nativeidentity.DirIncarnation, paths GuardedDirPaths,
	process nativeidentity.DirProcessRetirement, exclusion nativeidentity.DirExclusion,
	verifyFence func(context.Context) error) error {
	if ctx == nil || ctx.Err() != nil || !original.Valid() ||
		filepath.Dir(paths.BackingFile) != paths.BackingDirectory || !exclusion.CoversRetirement(original, paths.Digest(), process, time.Now()) {
		return ErrGuardedDirObservation
	}
	ctx, cancel := context.WithDeadline(ctx, process.ExpiresAt)
	defer cancel()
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
		return ErrGuardedDirIdentityMismatch
	}
	defer file.Close()
	if !currentLocalDirectoryMount(ctx, outer, guardedDirMountReview(a, a.BackingDirectory, false)) ||
		!readGuardedBacking(int(file.Fd()), a) {
		return ErrGuardedDirIdentityMismatch
	}
	loop, err := readGuardedDirPath(fmt.Sprintf("/dev/loop%d", a.LoopIndex), unix.O_RDONLY)
	if err != nil {
		return ErrGuardedDirIdentityMismatch
	}
	defer loop.Close()
	if !readGuardedLoop(int(loop.Fd()), a) {
		return ErrGuardedDirIdentityMismatch
	}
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
	if a.DeviceMapper.Present() {
		if err := VerifyGuardedDirDM(a.DeviceMapper, a.LoopIndex); err != nil {
			return err
		}
	}
	inner, err := readGuardedDirPath(paths.SourceDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	innerMatched := currentLocalDirectoryMount(ctx, inner, guardedDirMountReview(a, a.SourceDirectory, true))
	sourceUnmounted := !innerMatched && guardedDirSourceUnmounted(paths.SourceDirectory, inner)
	if inner.Close() != nil {
		return ErrGuardedDirObservation
	}
	if !innerMatched && !sourceUnmounted {
		return ErrGuardedDirIdentityMismatch
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	if innerMatched {
		if err := unix.Unmount(paths.SourceDirectory, unix.UMOUNT_NOFOLLOW); err != nil {
			if errors.Is(err, unix.EBUSY) {
				return ErrGuardedDirBusy
			}
			return ErrGuardedDirObservation
		}
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	if a.DeviceMapper.Present() {
		if err := RemoveGuardedDirDM(a.DeviceMapper, current); err != nil {
			return err
		}
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	if !readGuardedLoop(int(loop.Fd()), a) {
		return ErrGuardedDirIdentityMismatch
	}
	// From this point the same invocation must witness every remaining
	// effect. A lost acknowledgement or busy result after clearing the
	// loop does not establish a safe entry point in another invocation.
	if err := unix.IoctlSetInt(int(loop.Fd()), unix.LOOP_CLR_FD, 0); err != nil {
		return ErrGuardedDirUnreclaimed
	}
	if loop.Close() != nil || !current() {
		return ErrGuardedDirFenceLost
	}
	if err := removeRetiringGuardedDirLoop(ctx, int(control.Fd()), int(a.LoopIndex), current); err != nil {
		return err
	}
	if err := unlinkGuardedDirBacking(dir, name, int(file.Fd()), a, current); err != nil {
		if IsBusyError(err) {
			return ErrGuardedDirUnreclaimed
		}
		return err
	}
	if file.Close() != nil || unix.Fsync(dir) != nil {
		return fmt.Errorf("close and sync retired backing: %w", ErrGuardedDirObservation)
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	fd, err := unix.Openat2(dir, name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err == nil {
		unix.Close(fd)
	}
	if !errors.Is(err, unix.ENOENT) {
		return ErrGuardedDirUnreclaimed
	}
	return nil
}

// An uncovered mount directory is safe to leave alone. The original loop
// and mapper must still match and positively retire, so this observation
// cannot prove that a prior physical withdrawal occurred.
func guardedDirSourceUnmounted(path string, source *os.File) bool {
	parent, err := readGuardedDirPath(filepath.Dir(path), unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	defer parent.Close()
	const mask = unix.STATX_MNT_ID_UNIQUE | unix.STATX_TYPE | unix.STATX_UID | unix.STATX_MODE
	var inner, outer unix.Statx_t
	return unix.Statx(int(source.Fd()), "", unix.AT_EMPTY_PATH, mask, &inner) == nil &&
		unix.Statx(int(parent.Fd()), "", unix.AT_EMPTY_PATH, mask, &outer) == nil &&
		inner.Mask&mask == mask && outer.Mask&unix.STATX_MNT_ID_UNIQUE != 0 && inner.Mnt_id == outer.Mnt_id &&
		inner.Uid == 0 && inner.Mode&unix.S_IFMT == unix.S_IFDIR && inner.Mode&0022 == 0
}

func removeRetiringGuardedDirLoop(ctx context.Context, control, index int, current func() bool) error {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for current() {
		err := unix.IoctlSetInt(control, unix.LOOP_CTL_REMOVE, index)
		switch {
		case err == nil:
			if current() {
				return nil
			}
			return ErrGuardedDirFenceLost
		case !errors.Is(err, unix.EBUSY):
			return ErrGuardedDirUnreclaimed
		}
		select {
		case <-ctx.Done():
			return ErrGuardedDirUnreclaimed
		case <-tick.C:
		}
	}
	return ErrGuardedDirFenceLost
}

// GuardedDirDMRemoved reports positive evidence that the enrolled dm-linear
// device was removed earlier: a status call for the exact name+UUID returns
// ENXIO.
func GuardedDirDMRemoved(dm nativeidentity.DirDeviceMapper) bool {
	if !dm.Valid() {
		return false
	}
	ctl, err := openDMControl()
	if err != nil {
		return false
	}
	defer ctl.Close()
	buf := make([]byte, dmBufferSize)
	encodeDMHeader(buf, dm.Name, dm.UUID, 0, 0)
	_, callErr := dmCall(int(ctl.Fd()), dmDevStatus, buf)
	return callErr.errno == unix.ENXIO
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
		return fmt.Errorf("acquire backing write lease: %w: %v", ErrGuardedDirObservation, err)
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
		return fmt.Errorf("verify original backing references: %w", err)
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
		return ErrGuardedDirUnreclaimed
	}
	return nil
}

// VerifyGuardedDirSource checks only the exact mounted source. Native owners
// do not open the backing inode or loop device. Those checks belong to the
// separate storage custody and headroom observers.
func VerifyGuardedDirSource(ctx context.Context, a nativeidentity.DirAllocation, paths GuardedDirPaths) bool {
	if ctx == nil || ctx.Err() != nil || !a.Valid() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, guardedDirObservationTimeout)
	defer cancel()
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
	if ctx == nil || ctx.Err() != nil || !preStart.Valid() || !filepath.IsLocal(relative) || relative == "." || filepath.Clean(relative) != relative {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, guardedDirObservationTimeout)
	defer cancel()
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
	if ctx == nil || ctx.Err() != nil || !a.Valid() || !filepath.IsLocal(relative) || relative == "." || filepath.Clean(relative) != relative {
		return zero, ErrGuardedDirObservation
	}
	ctx, cancel := context.WithTimeout(ctx, guardedDirObservationTimeout)
	defer cancel()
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
