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
// custody and a spent durable physical retirement attempt. The chain is
// re-entry safe: every phase re-establishes positive identity evidence before
// acting and treats a positively verified completed phase as a no-op, so a
// storage_busy resume (or a crash between phases) never re-runs a destructive
// step on uncertain identity.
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
// The chain resumes by evidence, never by pathname or index alone: a phase is
// skipped only when its completion is proven against the exact enrolled
// identity (unbound/removed loop, ENXIO device-mapper status, ENOENT backing
// with the source no longer the enrolled mount). Any other deviation is
// ErrGuardedDirIdentityMismatch and the caller must hold the charge.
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
		if errors.Is(err, unix.ENOENT) {
			// Positive end-state evidence: the exact backing inode is gone, so
			// a previous entry completed the unlink. Only the final
			// unreachability proof remains.
			return withdrawnGuardedDirFinalProof(ctx, dir, name, a, paths, current)
		}
		return err
	}
	defer file.Close()
	loop, err := readGuardedDirPath(fmt.Sprintf("/dev/loop%d", a.LoopIndex), unix.O_RDONLY)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			// The loop node was already removed; resume at the backing phase.
			return withdrawGuardedDirBacking(ctx, dir, name, a, paths, current)
		}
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
	if inner.Close() != nil {
		return ErrGuardedDirObservation
	}
	if !currentLocalDirectoryMount(ctx, outer, guardedDirMountReview(a, a.BackingDirectory, false)) ||
		!currentGuardedDirNames(outer, paths, a) || !readGuardedBacking(int(file.Fd()), a) {
		return ErrGuardedDirIdentityMismatch
	}
	loopBound := readGuardedLoop(int(loop.Fd()), a)
	if a.DeviceMapper.Present() {
		dmErr := VerifyGuardedDirDM(a.DeviceMapper, a.LoopIndex)
		switch {
		case dmErr == nil:
		case GuardedDirDMRemoved(a.DeviceMapper):
			// Positively removed earlier; the loop and backing phases below
			// must still corroborate the exact original identity.
		default:
			return dmErr
		}
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	if innerMatched {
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
	}
	// else: the source was already unmounted in a previous entry. The loop and
	// backing phases below re-verify the exact original identity before any
	// further mutation, so a partial earlier chain resumes only on conclusive
	// evidence and never from the pathname alone.
	if a.DeviceMapper.Present() {
		if err := VerifyGuardedDirDM(a.DeviceMapper, a.LoopIndex); err == nil {
			if err := RemoveGuardedDirDM(a.DeviceMapper, current); err != nil {
				return err
			}
		} else if !GuardedDirDMRemoved(a.DeviceMapper) {
			return ErrGuardedDirIdentityMismatch
		}
	}
	if loopBound {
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
	} else {
		if !guardedLoopUnbound(int(loop.Fd())) {
			// The loop index now names a different binding. Removal of the exact
			// original loop must be proven, never assumed from the index alone.
			return ErrGuardedDirIdentityMismatch
		}
		if loop.Close() != nil || !current() {
			return ErrGuardedDirFenceLost
		}
		if err := unix.IoctlSetInt(int(control.Fd()), unix.LOOP_CTL_REMOVE, int(a.LoopIndex)); err != nil && !errors.Is(err, unix.ENXIO) {
			if errors.Is(err, unix.EBUSY) {
				return ErrGuardedDirBusy
			}
			return ErrGuardedDirObservation
		}
		if !current() {
			return ErrGuardedDirFenceLost
		}
	}
	return withdrawGuardedDirBacking(ctx, dir, name, a, paths, current)
}

// withdrawnGuardedDirFinalProof closes a resumed chain whose backing file is
// already gone: the backing pathname must be unreachable, the source must no
// longer be the enrolled mount, and the loop/dm devices must be positively
// absent before success is attested.
func withdrawnGuardedDirFinalProof(ctx context.Context, dir int, name string, a nativeidentity.DirAllocation, paths GuardedDirPaths, current func() bool) error {
	if _, err := unix.Openat2(dir, name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}); !errors.Is(err, unix.ENOENT) {
		return ErrGuardedDirUnreclaimed
	}
	if VerifyGuardedDirSource(ctx, a, paths) {
		return ErrGuardedDirUnreclaimed
	}
	if a.DeviceMapper.Present() && !GuardedDirDMRemoved(a.DeviceMapper) {
		return ErrGuardedDirUnreclaimed
	}
	loop, err := readGuardedDirPath(fmt.Sprintf("/dev/loop%d", a.LoopIndex), unix.O_RDONLY)
	if err == nil {
		defer loop.Close()
		if !guardedLoopUnbound(int(loop.Fd())) {
			return ErrGuardedDirUnreclaimed
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return ErrGuardedDirObservation
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	return nil
}

func withdrawGuardedDirBacking(ctx context.Context, dir int, name string, a nativeidentity.DirAllocation, paths GuardedDirPaths, current func() bool) error {
	file, err := openGuardedDir(dir, name, unix.O_RDWR, unix.RESOLVE_BENEATH|unix.RESOLVE_NO_XDEV)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return withdrawnGuardedDirFinalProof(ctx, dir, name, a, paths, current)
		}
		return err
	}
	defer file.Close()
	if err := unlinkGuardedDirBacking(dir, name, int(file.Fd()), a, current); err != nil {
		return err
	}
	if file.Close() != nil || unix.Fsync(dir) != nil {
		return ErrGuardedDirObservation
	}
	if !current() {
		return ErrGuardedDirFenceLost
	}
	// Positive post-retirement unreachability proof: the backing filename must
	// now return ENOENT and the source directory must no longer be the enrolled mount.
	return withdrawnGuardedDirFinalProof(ctx, dir, name, a, paths, current)
}

// guardedLoopUnbound reports positive evidence that the loop device was
// cleared in an earlier chain entry: the kernel reports ENXIO for an unbound
// loop status, or a status with no backing device/inode at all.
func guardedLoopUnbound(fd int) bool {
	info, err := unix.IoctlLoopGetStatus64(fd)
	if err != nil {
		return errors.Is(err, unix.ENXIO)
	}
	return info.Device == 0 && info.Inode == 0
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
