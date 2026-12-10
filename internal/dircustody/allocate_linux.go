//go:build linux

package dircustody

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"golang.org/x/sys/unix"
)

// AllocateSpec defines all inputs required to reserve and mount an exclusive
// guarded-dir ext4 allocation (direct loop or anonymous/encapsulated dm-linear)
// before guest start.
type AllocateSpec struct {
	AllocationID       string `json:"allocation_id"`
	Controller         string `json:"controller"`
	RepositoryID       string `json:"repository_id"`
	GroupID            string `json:"group_id"`
	Host               string `json:"host"`
	GARMPoolID         string `json:"garm_pool_id"`
	NativeProject      string `json:"native_project"`
	NativePool         string `json:"native_pool"`
	NativeServerKey    string `json:"native_server_key"`
	NativeOrigin       string `json:"native_origin"`
	NativeScope        string `json:"native_scope"`
	DomainID           string `json:"domain_id"`
	PolicyDigest       string `json:"policy_digest"`
	OwnerIncarnation   string `json:"owner_incarnation"`
	OwnerScopeSHA256   string `json:"owner_scope_sha256"`
	StorageLayout      string `json:"storage_layout,omitempty"`
	BackingDirectory   string `json:"backing_directory"`
	BackingFileName    string `json:"backing_file_name"`
	SourceDirectory    string `json:"source_directory"`
	AllocatedBytes     uint64 `json:"allocated_bytes"`
	UseDeviceMapper    bool   `json:"use_device_mapper"`
	DMNamePrefix       string `json:"dm_name_prefix,omitempty"`
	MKFSPath           string `json:"mkfs_path"`
	MKFSSHA256         string `json:"mkfs_sha256"`
	LoopReservationDir string `json:"loop_reservation_dir"`
	ReservationDir     string `json:"reservation_dir"`
}

// AllocationResult is the durable, verified storage reservation returned before
// guest start and persisted outside the controller rollback domain.
type AllocationResult struct {
	Allocation   nativeidentity.DirAllocation        `json:"allocation"`
	Paths        remotedisktelemetry.GuardedDirPaths `json:"paths"`
	ReservedAt   time.Time                           `json:"reserved_at"`
	DeviceMapper bool                                `json:"use_device_mapper"`
}

func randomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", ErrHeld
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func verifyPinnedExecutable(path, wantSHA string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !validHash(wantSHA) {
		return ErrHeld
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return ErrHeld
	}
	f := os.NewFile(uintptr(fd), "pinned-exec")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0o022 != 0 {
		return ErrHeld
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ErrHeld
	}
	if hex.EncodeToString(h.Sum(nil)) != wantSHA {
		return ErrHeld
	}
	return nil
}

func statxDirMount(fd int, fileType uint16) (nativeidentity.DirMount, error) {
	const common = unix.STATX_TYPE | unix.STATX_INO | unix.STATX_MNT_ID_UNIQUE
	var st unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW|unix.AT_STATX_DONT_SYNC, common, &st) != nil ||
		st.Mask&common != common || st.Mode&unix.S_IFMT != fileType || st.Ino == 0 || st.Mnt_id == 0 {
		return nativeidentity.DirMount{}, ErrHeld
	}
	return nativeidentity.DirMount{
		MountID:     st.Mnt_id,
		Inode:       st.Ino,
		DeviceMajor: st.Dev_major,
		DeviceMinor: st.Dev_minor,
	}, nil
}

// ValidateAllocateSpec checks all static allocation parameters without making
// any kernel or filesystem changes.
func ValidateAllocateSpec(spec AllocateSpec) error {
	if !validHash(spec.AllocationID) ||
		spec.Controller == "" || spec.Host == "" || spec.RepositoryID == "" || spec.GroupID == "" || spec.GARMPoolID == "" ||
		spec.NativeProject == "" || spec.NativePool == "" ||
		!validHash(spec.NativeServerKey) || !validHash(spec.NativeOrigin) || !validHash(spec.NativeScope) ||
		!validHash(spec.DomainID) || !validHash(spec.PolicyDigest) ||
		!validHash(spec.OwnerIncarnation) || !validHash(spec.OwnerScopeSHA256) ||
		spec.AllocatedBytes < 1<<20 || spec.AllocatedBytes > 1<<50 || spec.AllocatedBytes%4096 != 0 {
		return ErrHeld
	}
	if !filepath.IsAbs(spec.BackingDirectory) || filepath.Clean(spec.BackingDirectory) != spec.BackingDirectory || spec.BackingDirectory == "/" ||
		!filepath.IsAbs(spec.SourceDirectory) || filepath.Clean(spec.SourceDirectory) != spec.SourceDirectory || spec.SourceDirectory == "/" ||
		!filepath.IsAbs(spec.LoopReservationDir) || filepath.Clean(spec.LoopReservationDir) != spec.LoopReservationDir || spec.LoopReservationDir == "/" ||
		!filepath.IsAbs(spec.ReservationDir) || filepath.Clean(spec.ReservationDir) != spec.ReservationDir || spec.ReservationDir == "/" ||
		spec.BackingFileName == "" || filepath.Base(spec.BackingFileName) != spec.BackingFileName ||
		strings.Contains(spec.BackingFileName, "..") || strings.Contains(spec.BackingFileName, "/") {
		return ErrHeld
	}
	if !validHash(spec.MKFSSHA256) || !filepath.IsAbs(spec.MKFSPath) || filepath.Clean(spec.MKFSPath) != spec.MKFSPath {
		return ErrHeld
	}
	return nil
}

// AllocateStorage reserves a dedicated ext4 backing image, binds it exclusively
// to a reserved loop device (and optional dm-linear target), mounts it privately
// at SourceDirectory, probes the exact kernel identities, and persists a
// durable reservation record outside the controller rollback domain.
// The backing is a named single-link root-owned file created with O_EXCL under
// the commissioned platform boundary (nativeidentity.DirBackingCustodyClass):
// the deterministic path lets the independent custodian re-verify the recorded
// (device, inode, mount) identity and positively retire or recover the exact
// allocation after any process restart, which an anonymous O_TMPFILE inode
// could never re-establish once the allocating process exits. Any failure
// unwinds partial kernel state created in this call and never falls
// back to an unverified dir pool.
func AllocateStorage(ctx context.Context, spec AllocateSpec) (AllocationResult, error) {
	var zero AllocationResult
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || ValidateAllocateSpec(spec) != nil {
		return zero, ErrHeld
	}
	if err := verifyPinnedExecutable(spec.MKFSPath, spec.MKFSSHA256); err != nil {
		return zero, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var uts unix.Utsname
	if unix.Uname(&uts) != nil {
		return zero, ErrHeld
	}
	kernelRelease := unix.ByteSliceToString(uts.Release[:])
	if !strings.HasPrefix(kernelRelease, "6.12.") {
		return zero, ErrHeld
	}
	boot := readHostBootID()
	if boot == "" {
		return zero, ErrHeld
	}
	var mntNS unix.Stat_t
	if unix.Stat("/proc/self/ns/mnt", &mntNS) != nil || mntNS.Ino == 0 {
		return zero, ErrHeld
	}
	resDir, err := lockDirectory(spec.ReservationDir)
	if err != nil {
		return zero, err
	}
	defer resDir.Close()
	if _, err := readRecord(resDir, "reservation.json"); !errors.Is(err, errRecordAbsent) {
		return zero, ErrHeld
	}

	outerFD, err := unix.Openat2(unix.AT_FDCWD, spec.BackingDirectory, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return zero, ErrHeld
	}
	outer := os.NewFile(uintptr(outerFD), "backing-dir")
	defer outer.Close()
	var outerSt unix.Stat_t
	var outerFS unix.Statfs_t
	if unix.Fstat(outerFD, &outerSt) != nil || outerSt.Uid != 0 || outerSt.Gid != 0 || outerSt.Mode != unix.S_IFDIR|0700 ||
		unix.Fstatfs(outerFD, &outerFS) != nil || outerFS.Type != unix.EXT4_SUPER_MAGIC || outerFS.Flags&unix.ST_RDONLY != 0 {
		return zero, ErrHeld
	}
	backingDirMount, err := statxDirMount(outerFD, unix.S_IFDIR)
	if err != nil {
		return zero, err
	}

	fsUUID, err := randomUUIDv4()
	if err != nil {
		return zero, err
	}
	backingPath := filepath.Join(spec.BackingDirectory, spec.BackingFileName)
	fileFD, err := unix.Openat2(outerFD, spec.BackingFileName, &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Mode:    0600,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return zero, ErrHeld
	}
	backingFile := os.NewFile(uintptr(fileFD), backingPath)
	committed := false
	var (
		mounted     bool
		dmCreated   nativeidentity.DirDeviceMapper
		loopBound   bool
		loopIndex   uint32
		loopCtlFile *os.File
		loopFile    *os.File
		loopLock    *os.File
	)
	defer func() {
		if committed {
			return
		}
		if mounted {
			_ = unix.Unmount(spec.SourceDirectory, unix.UMOUNT_NOFOLLOW)
		}
		if dmCreated.Present() {
			_ = remotedisktelemetry.RemoveGuardedDirDM(dmCreated, nil)
		}
		if loopBound && loopFile != nil {
			_ = unix.IoctlSetInt(int(loopFile.Fd()), unix.LOOP_CLR_FD, 0)
			_ = loopFile.Close()
			loopFile = nil
			if loopCtlFile != nil {
				_ = unix.IoctlSetInt(int(loopCtlFile.Fd()), unix.LOOP_CTL_REMOVE, int(loopIndex))
			}
		}
		if loopFile != nil {
			_ = loopFile.Close()
		}
		if loopCtlFile != nil {
			_ = loopCtlFile.Close()
		}
		if loopLock != nil {
			_ = loopLock.Close()
		}
		_ = backingFile.Close()
		_ = unix.Unlinkat(outerFD, spec.BackingFileName, 0)
	}()

	if err := unix.Fallocate(fileFD, 0, 0, int64(spec.AllocatedBytes)); err != nil {
		return zero, ErrHeld
	}
	if err := backingFile.Sync(); err != nil {
		return zero, ErrHeld
	}
	mkfsCmd := exec.CommandContext(ctx, spec.MKFSPath, "-t", "ext4", "-F", "-q", "-U", fsUUID, backingPath)
	mkfsCmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	if err := mkfsCmd.Run(); err != nil {
		return zero, ErrHeld
	}
	if err := backingFile.Sync(); err != nil {
		return zero, ErrHeld
	}
	backingFileMount, err := statxDirMount(fileFD, unix.S_IFREG)
	if err != nil {
		return zero, err
	}

	ctlFD, err := unix.Openat2(unix.AT_FDCWD, "/dev/loop-control", &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return zero, ErrHeld
	}
	loopCtlFile = os.NewFile(uintptr(ctlFD), "/dev/loop-control")
	freeNum, err := unix.IoctlRetInt(ctlFD, unix.LOOP_CTL_GET_FREE)
	if err != nil || freeNum < 0 {
		return zero, ErrHeld
	}
	loopIndex = uint32(freeNum)
	lfd, err := unix.Openat2(unix.AT_FDCWD, fmt.Sprintf("/dev/loop%d", loopIndex), &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return zero, ErrHeld
	}
	loopFile = os.NewFile(uintptr(lfd), fmt.Sprintf("/dev/loop%d", loopIndex))
	if err := unix.IoctlSetInt(lfd, unix.LOOP_SET_FD, fileFD); err != nil {
		return zero, ErrHeld
	}
	loopBound = true
	var loopDiskSeq uint64
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(lfd), unix.BLKGETDISKSEQ, uintptr(unsafe.Pointer(&loopDiskSeq))); errno != 0 || loopDiskSeq == 0 {
		return zero, ErrHeld
	}

	mountDevice := fmt.Sprintf("/dev/loop%d", loopIndex)
	if spec.UseDeviceMapper {
		prefix := spec.DMNamePrefix
		if prefix == "" {
			prefix = "garm-dir"
		}
		dmName := fmt.Sprintf("%s-%s", prefix, spec.AllocationID[:16])
		dmUUID := fmt.Sprintf("GARM-DIR-%s", spec.AllocationID[:32])
		dm, err := remotedisktelemetry.CreateGuardedDirDM(dmName, dmUUID, loopIndex, spec.AllocatedBytes/512)
		if err != nil {
			return zero, err
		}
		dmCreated = dm
		mountDevice = fmt.Sprintf("/dev/dm-%d", dm.DeviceMinor)
	}

	if err := unix.Mount(mountDevice, spec.SourceDirectory, "ext4", unix.MS_NOSUID|unix.MS_NODEV, ""); err != nil {
		return zero, ErrHeld
	}
	mounted = true
	if err := unix.Mount("", spec.SourceDirectory, "", unix.MS_PRIVATE, ""); err != nil {
		return zero, ErrHeld
	}

	srcFD, err := unix.Openat2(unix.AT_FDCWD, spec.SourceDirectory, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return zero, ErrHeld
	}
	sourceMount, err := statxDirMount(srcFD, unix.S_IFDIR)
	_ = unix.Close(srcFD)
	if err != nil {
		return zero, err
	}

	alloc := nativeidentity.DirAllocation{
		Version:             nativeidentity.DirStagedAllocationVersion,
		StorageBackend:      nativeidentity.DirStorageBackend,
		ID:                  spec.AllocationID,
		RequestKey:          spec.AllocationID,
		Controller:          spec.Controller,
		RepositoryID:        spec.RepositoryID,
		GroupID:             spec.GroupID,
		Host:                spec.Host,
		GARMPoolID:          spec.GARMPoolID,
		NativeProject:       spec.NativeProject,
		NativePool:          spec.NativePool,
		NativeServerKey:     spec.NativeServerKey,
		NativeOrigin:        spec.NativeOrigin,
		NativeScope:         spec.NativeScope,
		DomainID:            spec.DomainID,
		PolicyDigest:        spec.PolicyDigest,
		OwnerIncarnation:    spec.OwnerIncarnation,
		OwnerScopeSHA256:    spec.OwnerScopeSHA256,
		BootID:              boot,
		KernelRelease:       kernelRelease,
		MountNamespaceInode: mntNS.Ino,
		BackingDirectory:    backingDirMount,
		BackingFile:         backingFileMount,
		SourceDirectory:     sourceMount,
		LoopIndex:           loopIndex,
		DiskSequence:        loopDiskSeq,
		DeviceMapper:        dmCreated,
		FilesystemUUID:      fsUUID,
		AllocatedBytes:      spec.AllocatedBytes,
		StorageLayout:       spec.StorageLayout,
	}
	paths := remotedisktelemetry.GuardedDirPaths{
		BackingDirectory: spec.BackingDirectory,
		BackingFile:      backingPath,
		SourceDirectory:  spec.SourceDirectory,
	}
	if !alloc.Valid() {
		return zero, ErrHeld
	}
	loopLock, err = acquireLoopReservation(spec.LoopReservationDir, alloc)
	if err != nil {
		return zero, err
	}
	if _, err := remotedisktelemetry.ProbeGuardedDirAllocation(ctx, alloc, paths); err != nil {
		return zero, err
	}
	res := AllocationResult{
		Allocation:   alloc,
		Paths:        paths,
		ReservedAt:   time.Now().UTC(),
		DeviceMapper: spec.UseDeviceMapper,
	}
	if err := writeRecord(resDir, "reservation.json", canonical(res)); err != nil {
		return zero, err
	}
	committed = true
	_ = loopLock.Close()
	_ = loopFile.Close()
	_ = loopCtlFile.Close()
	_ = backingFile.Close()
	return res, nil
}
