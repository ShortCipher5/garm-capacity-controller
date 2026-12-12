package remotedisktelemetry

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

var ErrGuardedDirObservation = errors.New("enrolled dir allocation could not be verified; hold capacity")

// GuardedDirPaths is retained local configuration for an already enrolled
// allocation. The loop device is always derived from the enrolled index.
type GuardedDirPaths struct {
	BackingDirectory string `json:"backing_directory"`
	BackingFile      string `json:"backing_file"`
	SourceDirectory  string `json:"source_directory"`
}

// GuardedDirHeadroom is an observation of the outer filesystem. Its available
// bytes are never interpreted as storage retirement or a per-runner refund.
type GuardedDirHeadroom struct {
	AllocationSHA256 string    `json:"allocation_sha256"`
	ObservedAt       time.Time `json:"observed_at"`
	AvailableBytes   uint64    `json:"available_bytes"`
}

func observedDirMount(fd int, want nativeidentity.DirMount, fileType uint16) bool {
	const common = unix.STATX_TYPE | unix.STATX_INO | unix.STATX_MNT_ID_UNIQUE
	var st unix.Statx_t
	return unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW|unix.AT_STATX_DONT_SYNC, common, &st) == nil &&
		st.Mask&common == common && st.Mode&unix.S_IFMT == fileType && st.Ino == want.Inode &&
		st.Mnt_id == want.MountID && st.Dev_major == want.DeviceMajor && st.Dev_minor == want.DeviceMinor
}

func readGuardedDirPath(path string, flags uint64) (*os.File, error) {
	if !filepath.IsAbs(path) || path == "/" || filepath.Clean(path) != path {
		return nil, ErrGuardedDirObservation
	}
	return openGuardedDir(unix.AT_FDCWD, path, flags, 0)
}

func openGuardedDir(parent int, path string, flags, resolve uint64) (*os.File, error) {
	flags |= unix.O_CLOEXEC | unix.O_NOFOLLOW
	if flags&unix.O_PATH == 0 {
		flags |= unix.O_NONBLOCK
	}
	fd, err := unix.Openat2(parent, path, &unix.OpenHow{
		Flags:   flags,
		Resolve: resolve | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, ErrGuardedDirObservation
	}
	return os.NewFile(uintptr(fd), "guarded-dir-observation"), nil
}

func currentGuardedDirNames(outer *os.File, paths GuardedDirPaths, a nativeidentity.DirAllocation) bool {
	for _, entry := range []struct {
		path  string
		mount nativeidentity.DirMount
	}{{paths.BackingDirectory, a.BackingDirectory}, {paths.SourceDirectory, a.SourceDirectory}} {
		file, err := readGuardedDirPath(entry.path, unix.O_PATH|unix.O_DIRECTORY)
		if err != nil {
			return false
		}
		matched := observedDirMount(int(file.Fd()), entry.mount, unix.S_IFDIR)
		file.Close()
		if !matched {
			return false
		}
	}
	file, err := openGuardedDir(int(outer.Fd()), filepath.Base(paths.BackingFile), unix.O_PATH, unix.RESOLVE_BENEATH|unix.RESOLVE_NO_XDEV)
	if err != nil {
		return false
	}
	defer file.Close()
	return observedDirMount(int(file.Fd()), a.BackingFile, unix.S_IFREG)
}

func guardedDirMountReview(a nativeidentity.DirAllocation, mount nativeidentity.DirMount, private bool) localReview {
	return localReview{
		scope: hostinventory.DirFilesystemScope{
			HostFingerprint: a.NativeServerKey, StoragePool: a.NativePool, BootID: a.BootID,
			MountNamespace: a.MountNamespaceInode, MountID: mount.MountID,
			DeviceMajor: mount.DeviceMajor, DeviceMinor: mount.DeviceMinor,
		},
		inode: mount.Inode, privateMountRoot: private,
	}
}

func guardedDirAvailable(fs unix.Statfs_t) (uint64, bool) {
	if fs.Type != unix.EXT4_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY != 0 || fs.Frsize <= 0 ||
		fs.Bavail > fs.Bfree || fs.Bfree > fs.Blocks || fs.Bavail > math.MaxUint64/uint64(fs.Frsize) {
		return 0, false
	}
	return fs.Bavail * uint64(fs.Frsize), true
}

func guardedLoopMatches(a nativeidentity.DirAllocation, info *unix.LoopInfo64, diskSequence uint64) bool {
	return info != nil && info.Number == a.LoopIndex && diskSequence == a.DiskSequence &&
		info.Inode == a.BackingFile.Inode && unix.Major(info.Device) == a.BackingFile.DeviceMajor &&
		unix.Minor(info.Device) == a.BackingFile.DeviceMinor && info.Offset == 0 && info.Sizelimit == 0 &&
		info.Encrypt_type == 0 && info.Flags & ^uint32(unix.LO_FLAGS_DIRECT_IO) == 0
}

func readGuardedLoop(fd int, a nativeidentity.DirAllocation) bool {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFBLK || st.Uid != 0 || st.Mode&0o077 != 0 ||
		unix.Major(uint64(st.Rdev)) != 7 || unix.Minor(uint64(st.Rdev)) != a.LoopIndex {
		return false
	}
	var sequence uint64
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.BLKGETDISKSEQ, uintptr(unsafe.Pointer(&sequence)))
	info, err := unix.IoctlLoopGetStatus64(fd)
	return errno == 0 && err == nil && guardedLoopMatches(a, info, sequence)
}

func guardedBackingMetadataMatches(st unix.Stat_t, allocated uint64) bool {
	return st.Nlink == 1 && st.Uid == 0 && st.Mode&0o077 == 0 && st.Size == int64(allocated) &&
		st.Blocks >= int64(allocated/512)
}

func readGuardedBacking(fd int, a nativeidentity.DirAllocation) bool {
	var st unix.Stat_t
	if !observedDirMount(fd, a.BackingFile, unix.S_IFREG) || unix.Fstat(fd, &st) != nil ||
		!guardedBackingMetadataMatches(st, a.AllocatedBytes) {
		return false
	}
	// ext4 superblock magic and UUID, read through the verified backing inode.
	var header [120]byte
	n, err := unix.Pread(fd, header[:], 1024)
	return err == nil && n == len(header) && binary.LittleEndian.Uint16(header[56:58]) == 0xef53 &&
		hex.EncodeToString(header[104:120]) == compactDirUUID(a.FilesystemUUID)
}

func compactDirUUID(uuid string) string {
	return uuid[:8] + uuid[9:13] + uuid[14:18] + uuid[19:23] + uuid[24:]
}

// GuardedDirUsage is an attributable observation of one enrolled runner's own
// ext4 filesystem and the exact block device backing it. UsedBytes and
// TotalBytes describe only the runner's mounted filesystem, never host free
// space. Device is the canonical "major:minor" cgroup io.stat key.
type GuardedDirUsage struct {
	AllocationSHA256 string    `json:"allocation_sha256"`
	Device           string    `json:"device"`
	UsedBytes        uint64    `json:"used_bytes"`
	TotalBytes       uint64    `json:"total_bytes"`
	ObservedAt       time.Time `json:"observed_at"`
}

// ProbeGuardedDirUsage rechecks the enrolled backing file, loop device,
// optional dm-linear target and private SourceDirectory mount, then reads the
// occupied byte gauge from that exact mounted filesystem. It performs no Incus
// or kernel mutation and grants no custody, sizing or retirement authority.
func ProbeGuardedDirUsage(ctx context.Context, a nativeidentity.DirAllocation, paths GuardedDirPaths) (GuardedDirUsage, error) {
	var empty GuardedDirUsage
	if ctx == nil || ctx.Err() != nil || !a.Valid() || !a.Staged() || filepath.Dir(paths.BackingFile) != paths.BackingDirectory {
		return empty, ErrGuardedDirObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var uts unix.Utsname
	if unix.Uname(&uts) != nil || unix.ByteSliceToString(uts.Release[:]) != a.KernelRelease {
		return empty, ErrGuardedDirObservation
	}
	outer, err := readGuardedDirPath(paths.BackingDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return empty, err
	}
	defer outer.Close()
	var backingDirectory unix.Stat_t
	if unix.Fstat(int(outer.Fd()), &backingDirectory) != nil || backingDirectory.Uid != 0 || backingDirectory.Gid != 0 || backingDirectory.Mode&0o077 != 0 {
		return empty, ErrGuardedDirObservation
	}
	inner, err := readGuardedDirPath(paths.SourceDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return empty, err
	}
	defer inner.Close()
	backing, err := openGuardedDir(int(outer.Fd()), filepath.Base(paths.BackingFile), unix.O_RDONLY, unix.RESOLVE_BENEATH|unix.RESOLVE_NO_XDEV)
	if err != nil {
		return empty, err
	}
	defer backing.Close()
	loop, err := readGuardedDirPath(fmt.Sprintf("/dev/loop%d", a.LoopIndex), unix.O_RDONLY)
	if err != nil {
		return empty, err
	}
	defer loop.Close()
	device := fmt.Sprintf("7:%d", a.LoopIndex)
	extra := func() bool {
		if a.DeviceMapper.Present() {
			if VerifyGuardedDirDM(a.DeviceMapper, a.LoopIndex) != nil {
				return false
			}
			device = fmt.Sprintf("%d:%d", a.DeviceMapper.DeviceMajor, a.DeviceMapper.DeviceMinor)
		}
		return currentLocalDirectoryMount(ctx, outer, guardedDirMountReview(a, a.BackingDirectory, false)) &&
			currentLocalDirectoryMount(ctx, inner, guardedDirMountReview(a, a.SourceDirectory, true)) &&
			readGuardedBacking(int(backing.Fd()), a) && readGuardedLoop(int(loop.Fd()), a)
	}
	if !extra() {
		return empty, ErrGuardedDirObservation
	}
	var innerFS unix.Statfs_t
	at := time.Now().UTC()
	if unix.Fstatfs(int(inner.Fd()), &innerFS) != nil {
		return empty, ErrGuardedDirObservation
	}
	if _, ok := guardedDirAvailable(innerFS); !ok || innerFS.Blocks < innerFS.Bfree ||
		innerFS.Blocks > math.MaxUint64/uint64(innerFS.Frsize) || !extra() || !currentGuardedDirNames(outer, paths, a) || ctx.Err() != nil {
		return empty, ErrGuardedDirObservation
	}
	frsize := uint64(innerFS.Frsize)
	return GuardedDirUsage{
		AllocationSHA256: a.Digest(),
		Device:           device,
		UsedBytes:        (innerFS.Blocks - innerFS.Bfree) * frsize,
		TotalBytes:       innerFS.Blocks * frsize,
		ObservedAt:       at,
	}, nil
}

// ProbeGuardedDirAllocation rechecks the already enrolled loop relationship
// and samples the backing filesystem. It performs no Incus or kernel mutation.
// It cannot establish exclusive custody, sign enrollment, or release a charge.
func ProbeGuardedDirAllocation(ctx context.Context, a nativeidentity.DirAllocation, paths GuardedDirPaths) (GuardedDirHeadroom, error) {
	var empty GuardedDirHeadroom
	if ctx == nil || ctx.Err() != nil || !a.Valid() || filepath.Dir(paths.BackingFile) != paths.BackingDirectory {
		return empty, ErrGuardedDirObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var uts unix.Utsname
	if unix.Uname(&uts) != nil || unix.ByteSliceToString(uts.Release[:]) != a.KernelRelease {
		return empty, ErrGuardedDirObservation
	}
	outer, err := readGuardedDirPath(paths.BackingDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return empty, err
	}
	defer outer.Close()
	var backingDirectory unix.Stat_t
	if unix.Fstat(int(outer.Fd()), &backingDirectory) != nil || backingDirectory.Uid != 0 || backingDirectory.Gid != 0 || backingDirectory.Mode&0o077 != 0 {
		return empty, ErrGuardedDirObservation
	}
	inner, err := readGuardedDirPath(paths.SourceDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return empty, err
	}
	defer inner.Close()
	backing, err := openGuardedDir(int(outer.Fd()), filepath.Base(paths.BackingFile), unix.O_RDONLY, unix.RESOLVE_BENEATH|unix.RESOLVE_NO_XDEV)
	if err != nil {
		return empty, err
	}
	defer backing.Close()
	loop, err := readGuardedDirPath(fmt.Sprintf("/dev/loop%d", a.LoopIndex), unix.O_RDONLY)
	if err != nil {
		return empty, err
	}
	defer loop.Close()
	extra := func() bool {
		if a.DeviceMapper.Present() && VerifyGuardedDirDM(a.DeviceMapper, a.LoopIndex) != nil {
			return false
		}
		return currentLocalDirectoryMount(ctx, outer, guardedDirMountReview(a, a.BackingDirectory, false)) &&
			currentLocalDirectoryMount(ctx, inner, guardedDirMountReview(a, a.SourceDirectory, true)) &&
			readGuardedBacking(int(backing.Fd()), a) && readGuardedLoop(int(loop.Fd()), a)
	}
	if !extra() {
		return empty, ErrGuardedDirObservation
	}
	var outerFS, innerFS unix.Statfs_t
	at := time.Now().UTC()
	if unix.Fstatfs(int(outer.Fd()), &outerFS) != nil || unix.Fstatfs(int(inner.Fd()), &innerFS) != nil {
		return empty, ErrGuardedDirObservation
	}
	available, ok := guardedDirAvailable(outerFS)
	if _, innerOK := guardedDirAvailable(innerFS); !ok || !innerOK || !extra() || !currentGuardedDirNames(outer, paths, a) || ctx.Err() != nil {
		return empty, ErrGuardedDirObservation
	}
	return GuardedDirHeadroom{AllocationSHA256: a.Digest(), ObservedAt: at, AvailableBytes: available}, nil
}
