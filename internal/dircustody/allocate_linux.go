//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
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
	ExclusionPolicySHA256 string                              `json:"exclusion_policy_sha256,omitempty"`
	Allocation            nativeidentity.DirAllocation        `json:"allocation"`
	Paths                 remotedisktelemetry.GuardedDirPaths `json:"paths"`
	ReservedAt            time.Time                           `json:"reserved_at"`
	DeviceMapper          bool                                `json:"use_device_mapper"`
}

// allocationIntent is the durable intent written BEFORE any physical write.
// It binds the exact spec, the filesystem UUID chosen for this operation, and
// the boot generation that started it, so a restart resumes the same
// operation instead of creating a second object — and a stale-boot resume
// holds for reconciliation instead of adopting state from a previous
// incarnation of the machine.
type allocationIntent struct {
	Spec           AllocateSpec `json:"spec"`
	FilesystemUUID string       `json:"filesystem_uuid"`
	BootID         string       `json:"boot_id"`
	StartedAt      time.Time    `json:"started_at"`
}

// backingRecord retains the exact backing file identity as soon as it exists.
type backingRecord struct {
	BackingFile nativeidentity.DirMount `json:"backing_file"`
}

// loopBindingRecord retains the exact loop binding. It is the one replaceable
// phase record: re-binding after a restart reports a fresh disk sequence, which
// only ever enters the not-yet-published allocation.
type loopBindingRecord struct {
	LoopIndex    uint32 `json:"loop_index"`
	DiskSequence uint64 `json:"disk_sequence"`
}

// dmRecord retains the exact kernel-assigned dm identity as soon as it exists.
type dmRecord struct {
	DeviceMapper nativeidentity.DirDeviceMapper `json:"device_mapper"`
}

var errExists = errors.New("guarded dir backing file already exists")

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

// allocEffects isolates the physical syscall chain from the resumable phase
// state machine. Production builds real kernel objects; tests substitute fakes
// to prove crash-boundary and identity-verification behavior without loop
// devices. Every identity check is positive evidence, never pathname or index
// alone.
type allocEffects struct {
	// createFile creates the backing file exclusively, formats it with the
	// pinned mkfs and recorded UUID, and returns its exact mount identity.
	createFile func(ctx context.Context, outerFD int, name string, bytes uint64, fsUUID string, spec AllocateSpec) (int, nativeidentity.DirMount, error)
	// adoptFile positively adopts a pre-existing file at the deterministic
	// path: it must be unformatted (all zeros, so our interrupted mkfs can be
	// re-run) or formatted with exactly the recorded UUID and size.
	adoptFile func(ctx context.Context, outerFD int, name string, bytes uint64, fsUUID string, spec AllocateSpec) (int, nativeidentity.DirMount, error)
	// verifyFile re-verifies a recorded backing identity against the live file.
	verifyFile func(fd int, rec backingRecord, bytes uint64, fsUUID string) error
	// bindLoop binds the backing fd to a free loop device and returns its
	// index, disk sequence, and open descriptors.
	bindLoop func(ctx context.Context, backingFD int) (uint32, uint64, int, int, error)
	// findBoundLoop positively proves whether a loop device already binds the
	// exact recorded backing identity (crash after bind, before the durable
	// record). found=false is returned only after a complete scan.
	findBoundLoop func(rec backingRecord) (index uint32, diskseq uint64, found bool, err error)
	// loopBoundTo positively verifies the recorded loop still binds the exact
	// recorded backing identity; it returns ok=false when re-binding is safe.
	loopBoundTo func(loopIndex uint32, rec backingRecord) (ok bool, diskseq uint64, err error)
	// unbindLoop releases a loop bound by this process after an unrecorded failure.
	unbindLoop func(ctlFD, loopFD int, loopIndex uint32)
	// lookupDM resolves the deterministic dm device by name+UUID, returning
	// present=false only on positive ENXIO absence.
	lookupDM func(name, uuid string, loopIndex uint32, sectors uint64) (nativeidentity.DirDeviceMapper, bool, error)
	// verifyDM verifies a fully recorded dm identity.
	verifyDM func(dm nativeidentity.DirDeviceMapper, loopIndex uint32) (present bool, err error)
	// createDM creates the deterministic dm-linear target.
	createDM func(name, uuid string, loopIndex uint32, sectors uint64) (nativeidentity.DirDeviceMapper, error)
	// mountSource mounts the device at the source directory.
	mountSource func(device, source string) error
	// sourceMount reports whether the source path is currently a mount and,
	// when it is, whether its underlying device matches the expected one.
	sourceMount func(source string, major, minor uint32) (mounted bool, ours bool, err error)
	// writeBindingRecord persists the loop binding evidence.
	writeBindingRecord func(resDir *os.File, rec loopBindingRecord) error
	// statxSource reads the mounted source root identity.
	statxSource func(source string) (nativeidentity.DirMount, error)
	// hostIdentity reads the pinned host observations (kernel release, boot
	// ID, mount-namespace inode) recorded into the allocation.
	hostIdentity func() (kernelRelease, bootID string, mntNSInode uint64, err error)
	// probe runs the full enrolled-allocation verification before publish.
	probe func(ctx context.Context, alloc nativeidentity.DirAllocation, paths remotedisktelemetry.GuardedDirPaths) error
}

// productionAllocEffects builds the real syscall-backed effects.
func productionAllocEffects() allocEffects {
	return allocEffects{
		createFile:    createBackingFile,
		adoptFile:     adoptBackingFile,
		verifyFile:    verifyBackingIdentity,
		bindLoop:      bindBackingLoop,
		findBoundLoop: findBoundLoopScan,
		loopBoundTo: func(loopIndex uint32, rec backingRecord) (bool, uint64, error) {
			path := fmt.Sprintf("/dev/loop%d", loopIndex)
			fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
			})
			if err != nil {
				return false, 0, nil
			}
			defer unix.Close(fd)
			info, err := unix.IoctlLoopGetStatus64(fd)
			if err != nil {
				return false, 0, nil
			}
			var seq uint64
			_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.BLKGETDISKSEQ, uintptr(unsafe.Pointer(&seq)))
			if errno != 0 {
				return false, 0, ErrHeld
			}
			return loopStatusMatchesBacking(info, rec, loopIndex), seq, nil
		},
		unbindLoop: func(ctlFD, loopFD int, loopIndex uint32) {
			_ = unix.IoctlSetInt(loopFD, unix.LOOP_CLR_FD, 0)
			_ = unix.Close(loopFD)
			_ = unix.IoctlSetInt(ctlFD, unix.LOOP_CTL_REMOVE, int(loopIndex))
		},
		lookupDM: remotedisktelemetry.LookupGuardedDirDM,
		verifyDM: func(dm nativeidentity.DirDeviceMapper, loopIndex uint32) (bool, error) {
			if err := remotedisktelemetry.VerifyGuardedDirDM(dm, loopIndex); err == nil {
				return true, nil
			}
			if remotedisktelemetry.GuardedDirDMRemoved(dm) {
				return false, nil
			}
			return false, ErrHeld
		},
		createDM: remotedisktelemetry.CreateGuardedDirDM,
		mountSource: func(device, source string) error {
			if err := unix.Mount(device, source, "ext4", unix.MS_NOSUID|unix.MS_NODEV, ""); err != nil {
				return ErrHeld
			}
			return unix.Mount("", source, "", unix.MS_PRIVATE, "")
		},
		sourceMount: func(source string, major, minor uint32) (bool, bool, error) {
			self, err := statxDirMountPath(source)
			if err != nil {
				return false, false, err
			}
			parent, err := statxDirMountPath(filepath.Dir(source))
			if err != nil {
				return false, false, err
			}
			if self.MountID == parent.MountID {
				return false, false, nil
			}
			var fs unix.Statfs_t
			if unix.Statfs(source, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC {
				return true, false, nil
			}
			return true, self.DeviceMajor == major && self.DeviceMinor == minor && self.Inode == 2, nil
		},
		writeBindingRecord: func(resDir *os.File, rec loopBindingRecord) error {
			return replaceRecord(resDir, "bound.json", canonical(rec))
		},
		statxSource: statxDirMountPath,
		hostIdentity: func() (string, string, uint64, error) {
			var uts unix.Utsname
			if unix.Uname(&uts) != nil {
				return "", "", 0, ErrHeld
			}
			kernelRelease := unix.ByteSliceToString(uts.Release[:])
			if !strings.HasPrefix(kernelRelease, "6.12.") {
				return "", "", 0, ErrHeld
			}
			boot := readHostBootID()
			if boot == "" {
				return "", "", 0, ErrHeld
			}
			var mntNS unix.Stat_t
			if unix.Stat("/proc/self/ns/mnt", &mntNS) != nil || mntNS.Ino == 0 {
				return "", "", 0, ErrHeld
			}
			return kernelRelease, boot, mntNS.Ino, nil
		},
		probe: func(ctx context.Context, alloc nativeidentity.DirAllocation, paths remotedisktelemetry.GuardedDirPaths) error {
			_, err := remotedisktelemetry.ProbeGuardedDirAllocation(ctx, alloc, paths)
			return err
		},
	}
}

func statxDirMountPath(path string) (nativeidentity.DirMount, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nativeidentity.DirMount{}, ErrHeld
	}
	defer unix.Close(fd)
	return statxDirMount(fd, unix.S_IFDIR)
}

func createBackingFile(ctx context.Context, outerFD int, name string, bytes uint64, fsUUID string, spec AllocateSpec) (int, nativeidentity.DirMount, error) {
	fd, err := unix.Openat2(outerFD, name, &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Mode:    0600,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.EEXIST) {
			return -1, nativeidentity.DirMount{}, errExists
		}
		return -1, nativeidentity.DirMount{}, ErrHeld
	}
	if formatBackingFile(ctx, fd, bytes, fsUUID, spec) != nil {
		_ = unix.Close(fd)
		return -1, nativeidentity.DirMount{}, ErrHeld
	}
	mount, err := statxDirMount(fd, unix.S_IFREG)
	if err != nil {
		_ = unix.Close(fd)
		return -1, nativeidentity.DirMount{}, err
	}
	return fd, mount, nil
}

// adoptBackingFile positively adopts a file left by an interrupted first
// attempt: exclusively reachable under the commissioned root-owned 0700
// backing directory, sized exactly, and either still unformatted so our own
// mkfs can be re-run, or already formatted with the UUID recorded in intent.
func adoptBackingFile(ctx context.Context, outerFD int, name string, bytes uint64, fsUUID string, spec AllocateSpec) (int, nativeidentity.DirMount, error) {
	fd, err := unix.Openat2(outerFD, name, &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return -1, nativeidentity.DirMount{}, ErrHeld
	}
	state, err := backingFileState(fd, bytes, fsUUID)
	if err != nil {
		_ = unix.Close(fd)
		return -1, nativeidentity.DirMount{}, errExists
	}
	if state == backingBlank && formatBackingFile(ctx, fd, bytes, fsUUID, spec) != nil {
		_ = unix.Close(fd)
		return -1, nativeidentity.DirMount{}, ErrHeld
	}
	if state == backingInvalid {
		_ = unix.Close(fd)
		return -1, nativeidentity.DirMount{}, errExists
	}
	mount, err := statxDirMount(fd, unix.S_IFREG)
	if err != nil {
		_ = unix.Close(fd)
		return -1, nativeidentity.DirMount{}, err
	}
	return fd, mount, nil
}

type backingState int

const (
	backingInvalid backingState = iota
	backingBlank
	backingFormatted
)

// backingFileState inspects the superblock without mutating: blank means the
// file is entirely unformatted (our interrupted first attempt before mkfs),
// formatted means ext4 with exactly the recorded UUID.
func backingFileState(fd int, bytes uint64, fsUUID string) (backingState, error) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Nlink != 1 || st.Uid != 0 || st.Mode&0o077 != 0 || uint64(st.Size) != bytes {
		return backingInvalid, ErrHeld
	}
	var header [120]byte
	n, err := unix.Pread(fd, header[:], 1024)
	if err != nil || n != len(header) {
		return backingInvalid, ErrHeld
	}
	if binary.LittleEndian.Uint16(header[56:58]) != 0xef53 {
		blank := true
		for _, b := range header {
			if b != 0 {
				blank = false
				break
			}
		}
		if blank {
			return backingBlank, nil
		}
		return backingInvalid, ErrHeld
	}
	if hex.EncodeToString(header[104:120]) != compactAllocUUID(fsUUID) {
		return backingInvalid, nil
	}
	return backingFormatted, nil
}

func formatBackingFile(ctx context.Context, fd int, bytes uint64, fsUUID string, spec AllocateSpec) error {
	if err := unix.Fallocate(fd, 0, 0, int64(bytes)); err != nil {
		return ErrHeld
	}
	// The allocator owns fd and opened it CLOEXEC. Give the formatter a
	// duplicate of the exact inode, never a second lookup by filename.
	// Discard would punch holes in the space reserved by fallocate.
	childFD, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return ErrHeld
	}
	f := os.NewFile(uintptr(childFD), "guarded-backing")
	defer f.Close()
	if f.Sync() != nil {
		return ErrHeld
	}
	mkfsCmd := exec.CommandContext(ctx, spec.MKFSPath, "-t", "ext4", "-F", "-q", "-E", "nodiscard", "-U", fsUUID, "/proc/self/fd/3")
	mkfsCmd.ExtraFiles = []*os.File{f}
	mkfsCmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	if err := mkfsCmd.Run(); err != nil {
		return ErrHeld
	}
	if f.Sync() != nil {
		return ErrHeld
	}
	return nil
}

// verifyBackingIdentity re-verifies a recorded backing identity against the
// live file: exact mount identity, single-link root-owned metadata, size, and
// the recorded ext4 UUID read through the verified inode.
func verifyBackingIdentity(fd int, rec backingRecord, bytes uint64, fsUUID string) error {
	mount, err := statxDirMount(fd, unix.S_IFREG)
	if err != nil || mount != rec.BackingFile {
		return ErrHeld
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Nlink != 1 || st.Uid != 0 || st.Mode&0o077 != 0 || uint64(st.Size) != bytes {
		return ErrHeld
	}
	var header [120]byte
	n, err := unix.Pread(fd, header[:], 1024)
	if err != nil || n != len(header) || binary.LittleEndian.Uint16(header[56:58]) != 0xef53 ||
		hex.EncodeToString(header[104:120]) != compactAllocUUID(fsUUID) {
		return ErrHeld
	}
	return nil
}

func compactAllocUUID(uuid string) string {
	return uuid[:8] + uuid[9:13] + uuid[14:18] + uuid[19:23] + uuid[24:]
}

// cleanupProvesOwnedObject reports whether the object at the deterministic
// path is still the exact object this attempt created or positively adopted:
// both the open descriptor and the live path must resolve to the recorded
// (device, inode) identity. Only then may cleanup unlink it.
func cleanupProvesOwnedObject(dirFD int, name string, fd int, want nativeidentity.DirMount) bool {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Ino != want.Inode ||
		unix.Major(uint64(st.Dev)) != want.DeviceMajor || unix.Minor(uint64(st.Dev)) != want.DeviceMinor {
		return false
	}
	var at unix.Stat_t
	if unix.Fstatat(dirFD, name, &at, unix.AT_SYMLINK_NOFOLLOW) != nil || at.Ino != want.Inode ||
		unix.Major(uint64(at.Dev)) != want.DeviceMajor || unix.Minor(uint64(at.Dev)) != want.DeviceMinor {
		return false
	}
	return true
}

func findBoundBackingLoop(rec backingRecord) (uint32, uint64, bool, error) {
	for index := uint32(0); index < 256; index++ {
		path := fmt.Sprintf("/dev/loop%d", index)
		fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
		})
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return 0, 0, false, ErrHeld
		}
		info, serr := unix.IoctlLoopGetStatus64(fd)
		var seq uint64
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.BLKGETDISKSEQ, uintptr(unsafe.Pointer(&seq)))
		_ = unix.Close(fd)
		if serr != nil || errno != 0 {
			continue
		}
		if info.Inode == rec.BackingFile.Inode &&
			unix.Major(info.Device) == rec.BackingFile.DeviceMajor && unix.Minor(info.Device) == rec.BackingFile.DeviceMinor &&
			info.Offset == 0 && info.Sizelimit == 0 {
			return index, seq, true, nil
		}
	}
	return 0, 0, false, nil
}

func bindBackingLoop(ctx context.Context, backingFD int) (uint32, uint64, int, int, error) {
	ctlFD, err := unix.Openat2(unix.AT_FDCWD, "/dev/loop-control", &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return 0, 0, -1, -1, ErrHeld
	}
	freeNum, err := unix.IoctlRetInt(ctlFD, unix.LOOP_CTL_GET_FREE)
	if err != nil || freeNum < 0 {
		_ = unix.Close(ctlFD)
		return 0, 0, -1, -1, ErrHeld
	}
	loopIndex := uint32(freeNum)
	lfd, err := unix.Openat2(unix.AT_FDCWD, fmt.Sprintf("/dev/loop%d", loopIndex), &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		_ = unix.Close(ctlFD)
		return 0, 0, -1, -1, ErrHeld
	}
	if err := unix.IoctlSetInt(lfd, unix.LOOP_SET_FD, backingFD); err != nil {
		_ = unix.Close(lfd)
		_ = unix.Close(ctlFD)
		return 0, 0, -1, -1, ErrHeld
	}
	var diskSeq uint64
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(lfd), unix.BLKGETDISKSEQ, uintptr(unsafe.Pointer(&diskSeq))); errno != 0 || diskSeq == 0 {
		_ = unix.IoctlSetInt(lfd, unix.LOOP_CLR_FD, 0)
		_ = unix.Close(lfd)
		_ = unix.Close(ctlFD)
		return 0, 0, -1, -1, ErrHeld
	}
	return loopIndex, diskSeq, ctlFD, lfd, nil
}

// loopBlockSysfsDir enumerates the kernel-authoritative set of allocated loop
// block devices. The production scan derives completeness from this set, so a
// found=false result is authoritative; tests override it with fixtures.
var loopBlockSysfsDir = "/sys/class/block"

// loopStatusMatchesBacking reports whether a live loop status carries exactly
// the recorded backing identity: same backing inode and device, no offset or
// size limit, and the status belongs to the loop index we opened.
func loopStatusMatchesBacking(info *unix.LoopInfo64, rec backingRecord, loopIndex uint32) bool {
	return info.Inode == rec.BackingFile.Inode &&
		unix.Major(info.Device) == rec.BackingFile.DeviceMajor && unix.Minor(info.Device) == rec.BackingFile.DeviceMinor &&
		info.Offset == 0 && info.Sizelimit == 0 && info.Number == loopIndex
}

// enumerateLoopIndices returns the sorted indices of every loop block device
// the kernel currently reports. It returns an error when the enumeration
// itself cannot be read, so callers can fail closed on an incomplete scan.
func enumerateLoopIndices() ([]uint32, error) {
	ents, err := os.ReadDir(loopBlockSysfsDir)
	if err != nil {
		return nil, ErrHeld
	}
	var indices []uint32
	for _, ent := range ents {
		name := ent.Name()
		if !strings.HasPrefix(name, "loop") {
			continue
		}
		n, err := strconv.ParseUint(name[len("loop"):], 10, 32)
		if err != nil {
			// loop-control, partition-style names (loop0p1) and any
			// non-index entry do not identify a base loop device.
			continue
		}
		indices = append(indices, uint32(n))
	}
	sort.Slice(indices, func(i, j int) bool { return indices[i] < indices[j] })
	return indices, nil
}

// probeLoopBinding positively determines whether one loop device binds the
// exact recorded backing identity. ENXIO from the status ioctl is positive
// evidence that this device is unbound; every other failure leaves the
// device's state unknown and fails the scan closed.
func probeLoopBinding(index uint32, rec backingRecord) (bound bool, diskseq uint64, err error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, fmt.Sprintf("/dev/loop%d", index), &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return false, 0, ErrHeld
	}
	defer unix.Close(fd)
	info, err := unix.IoctlLoopGetStatus64(fd)
	if err != nil {
		if errors.Is(err, unix.ENXIO) {
			return false, 0, nil
		}
		return false, 0, ErrHeld
	}
	if !loopStatusMatchesBacking(info, rec, index) {
		// Even a partial or offset binding still pins the original inode.
		if info.Inode == rec.BackingFile.Inode && unix.Major(info.Device) == rec.BackingFile.DeviceMajor && unix.Minor(info.Device) == rec.BackingFile.DeviceMinor {
			return false, 0, ErrHeld
		}
		return false, 0, nil
	}
	var seq uint64
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.BLKGETDISKSEQ, uintptr(unsafe.Pointer(&seq))); errno != 0 || seq == 0 {
		return false, 0, ErrHeld
	}
	return true, seq, nil
}

// findBoundLoopScan positively proves whether any allocated loop device binds
// the exact recorded backing identity (crash after bind, before the durable
// binding record). found=false is returned only after a complete scan of the
// kernel-enumerated device set; any unreadable or unverifiable device makes
// the scan incomplete so the caller holds instead of binding a second device.
func findBoundLoopScan(rec backingRecord) (uint32, uint64, bool, error) {
	indices, err := enumerateLoopIndices()
	if err != nil {
		return 0, 0, false, err
	}
	for _, idx := range indices {
		bound, seq, err := probeLoopBinding(idx, rec)
		if err != nil {
			return 0, 0, false, err
		}
		if bound {
			return idx, seq, true, nil
		}
	}
	return 0, 0, false, nil
}

// AllocateStorage reserves a dedicated ext4 backing image, binds it exclusively
// to a reserved loop device (and optional dm-linear target), mounts it privately
// at SourceDirectory, probes the exact kernel identities, and persists a
// durable reservation record outside the controller rollback domain.
//
// The operation is crash-recoverable: durable intent is recorded before any
// physical write, and each exact object identity is retained as soon as it
// exists. A restart resumes the same operation from the first unproven phase,
// re-verifying every recorded identity positively (never by pathname or index
// alone), recovers the original allocation when the result was lost after
// commit, or reports an explicit hold. The backing is a named single-link
// root-owned file created with O_EXCL under the commissioned platform
// boundary: the deterministic path lets the independent custodian re-verify
// the recorded (device, inode, mount) identity after any process restart,
// which an anonymous O_TMPFILE inode could never re-establish.
func AllocateStorage(ctx context.Context, spec AllocateSpec) (AllocationResult, error) {
	return allocateStorage(ctx, spec, productionAllocEffects())
}

// ErrSuccessorOwnerUnavailable indicates that a retired generation's
// protected owner identity was offered for different work.
var ErrSuccessorOwnerUnavailable = errors.New("fresh guarded-dir owner generation required")

// allocateLaneStorage isolates the phase intent of each demand-driven
// allocation beneath the host's protected reservation root. A partial
// earlier allocation is never renamed, erased or adopted by a new epoch.
func allocateLaneStorage(ctx context.Context, spec AllocateSpec, minFreeBytes uint64) (AllocationResult, error) {
	return allocateLaneStorageWithBacking(ctx, spec, minFreeBytes, productionAllocEffects(), nil)
}

func allocateLaneStorageWithBacking(ctx context.Context, spec AllocateSpec, minFreeBytes uint64, fx allocEffects, prepared *idleReady) (AllocationResult, error) {
	if ctx == nil || ctx.Err() != nil || minFreeBytes == 0 || ValidateAllocateSpec(spec) != nil || os.Geteuid() != 0 {
		return AllocationResult{}, ErrHeld
	}
	parent, err := lockDirectory(spec.ReservationDir)
	if err != nil {
		return AllocationResult{}, err
	}
	defer parent.Close()
	// Old provisioners wrote the first reservation directly below the root.
	// Replay that exact identity in place. A different identity with an
	// unfinished legacy intent requires independent reconciliation.
	if raw, err := readRecord(parent, "intent.json"); err == nil {
		var old allocationIntent
		if json.Unmarshal(raw, &old) != nil {
			return AllocationResult{}, ErrHeld
		}
		if old.Spec.AllocationID == spec.AllocationID {
			if prepared != nil {
				return AllocationResult{}, ErrHeld
			}
			// AllocateStorage takes the same directory lock.
			if err := unix.Flock(int(parent.Fd()), unix.LOCK_UN); err != nil {
				return AllocationResult{}, ErrHeld
			}
			return allocateStorageWithFloor(ctx, spec, fx, minFreeBytes)
		}
		if old.Spec.OwnerIncarnation == spec.OwnerIncarnation {
			return AllocationResult{}, ErrSuccessorOwnerUnavailable
		}
		if _, err := readRecord(parent, "reservation.json"); err != nil {
			return AllocationResult{}, ErrHeld
		}
	} else if !errors.Is(err, errRecordAbsent) {
		return AllocationResult{}, err
	}
	// The original owner generation can stage only one allocation. A
	// different operation must first present an independently born owner.
	name := spec.OwnerIncarnation
	if err := unix.Mkdirat(int(parent.Fd()), name, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return AllocationResult{}, err
	}
	if err := parent.Sync(); err != nil {
		return AllocationResult{}, err
	}
	spec.ReservationDir = filepath.Join(spec.ReservationDir, name)
	spec.BackingFileName = spec.AllocationID + ".img"
	generation, err := lockDirectory(spec.ReservationDir)
	if err != nil {
		return AllocationResult{}, err
	}
	raw, readErr := readRecord(generation, "intent.json")
	generation.Close()
	if readErr == nil {
		var old allocationIntent
		if json.Unmarshal(raw, &old) != nil {
			return AllocationResult{}, ErrHeld
		}
		if old.Spec.AllocationID != spec.AllocationID {
			return AllocationResult{}, ErrSuccessorOwnerUnavailable
		}
	} else if !errors.Is(readErr, errRecordAbsent) {
		return AllocationResult{}, readErr
	}
	return allocateStorageFromBacking(ctx, spec, fx, minFreeBytes, prepared)
}

func allocateStorage(ctx context.Context, spec AllocateSpec, fx allocEffects) (AllocationResult, error) {
	return allocateStorageWithFloor(ctx, spec, fx, 0)
}

func allocateStorageWithFloor(ctx context.Context, spec AllocateSpec, fx allocEffects, minFreeBytes uint64) (AllocationResult, error) {
	return allocateStorageFromBacking(ctx, spec, fx, minFreeBytes, nil)
}

func allocateStorageFromBacking(ctx context.Context, spec AllocateSpec, fx allocEffects, minFreeBytes uint64, prepared *idleReady) (AllocationResult, error) {
	var zero AllocationResult
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || ValidateAllocateSpec(spec) != nil {
		return zero, ErrHeld
	}
	if err := verifyPinnedExecutable(spec.MKFSPath, spec.MKFSSHA256); err != nil {
		return zero, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	kernelRelease, boot, mntNSInode, err := fx.hostIdentity()
	if err != nil || kernelRelease == "" || boot == "" || mntNSInode == 0 {
		return zero, ErrHeld
	}
	resDir, err := lockDirectory(spec.ReservationDir)
	if err != nil {
		return zero, err
	}
	defer resDir.Close()

	if prepared != nil {
		if prepared.Intent.Boot != boot || prepared.Intent.Kernel != kernelRelease || prepared.Intent.Namespace != mntNSInode || prepared.Intent.Request != spec.AllocationID || prepared.Intent.Size != spec.AllocatedBytes || prepared.seed(resDir, spec) != nil {
			return zero, ErrHeld
		}
	}
	// Committed result: recover the original allocation by re-verifying the
	// full recorded identity, or hold explicitly.
	if raw, err := readRecord(resDir, "reservation.json"); err == nil {
		var res AllocationResult
		if json.Unmarshal(raw, &res) != nil || !bytes.Equal(raw, canonical(res)) ||
			res.Allocation.ID != spec.AllocationID || !res.Allocation.Valid() ||
			prepared != nil && (res.Allocation.BackingFile != prepared.File || res.Allocation.FilesystemUUID != prepared.Intent.UUID || res.Allocation.BackingDirectory != prepared.Intent.Directory) ||
			res.Allocation.Controller != spec.Controller || res.Allocation.Host != spec.Host ||
			res.Allocation.RepositoryID != spec.RepositoryID || res.Allocation.GroupID != spec.GroupID ||
			res.Allocation.GARMPoolID != spec.GARMPoolID || res.Allocation.PolicyDigest != spec.PolicyDigest ||
			res.Allocation.DomainID != spec.DomainID || res.Allocation.OwnerIncarnation != spec.OwnerIncarnation ||
			res.Allocation.OwnerScopeSHA256 != spec.OwnerScopeSHA256 || res.Allocation.AllocatedBytes != spec.AllocatedBytes ||
			res.Allocation.StorageLayout != spec.StorageLayout ||
			res.Paths.BackingDirectory != spec.BackingDirectory || res.Paths.BackingFile != filepath.Join(spec.BackingDirectory, spec.BackingFileName) ||
			res.Paths.SourceDirectory != spec.SourceDirectory || fx.probe(ctx, res.Allocation, res.Paths) != nil {
			recordAllocHold(resDir, spec, "reservation_identity_mismatch")
			return zero, ErrHeld
		}
		return res, nil
	} else if !errors.Is(err, errRecordAbsent) {
		return zero, ErrHeld
	}

	fsUUID, err := loadOrCreateIntent(resDir, spec, boot)
	if err != nil {
		if errors.Is(err, errBootMismatch) {
			recordAllocHold(resDir, spec, "allocation_boot_mismatch_requires_reconciliation")
		} else {
			recordAllocHold(resDir, spec, "allocation_intent_mismatch")
		}
		return zero, ErrHeld
	}

	outerFD, err := unix.Openat2(unix.AT_FDCWD, spec.BackingDirectory, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return zero, ErrHeld
	}
	defer unix.Close(outerFD)
	var outerSt unix.Stat_t
	var outerFS unix.Statfs_t
	if unix.Fstat(outerFD, &outerSt) != nil || outerSt.Uid != 0 || outerSt.Gid != 0 || outerSt.Mode != unix.S_IFDIR|0700 ||
		unix.Fstatfs(outerFD, &outerFS) != nil || outerFS.Type != unix.EXT4_SUPER_MAGIC || outerFS.Flags&unix.ST_RDONLY != 0 {
		return zero, ErrHeld
	}
	backingDirMount, err := statxDirMount(outerFD, unix.S_IFDIR)
	if err != nil || prepared != nil && backingDirMount != prepared.Intent.Directory {
		return zero, ErrHeld
	}

	committed := false
	backingRecorded := false
	createdMount := nativeidentity.DirMount{}
	var (
		backingFD  = -1
		loopCtlFD  = -1
		loopFD     = -1
		loopIndex  uint32
		diskSeq    uint64
		backingRec backingRecord
	)
	defer func() {
		if loopCtlFD >= 0 {
			_ = unix.Close(loopCtlFD)
		}
		if backingFD >= 0 {
			_ = unix.Close(backingFD)
		}
		if committed || backingRecorded {
			// Every later phase (loop, dm, mount) is resumable from its own
			// durable record, so recorded state stays charged for the next
			// call instead of being unwound.
			if loopFD >= 0 {
				_ = unix.Close(loopFD)
			}
			return
		}
		// Only the backing file can exist without a durable record (a failure
		// inside phase 1); it is unwound here, but ONLY after proving the
		// object at the deterministic path is still the exact object this
		// attempt created or positively adopted. A swapped, replaced or
		// unverifiable pathname is left untouched for reconciliation; cleanup
		// never removes by path alone.
		if loopFD >= 0 {
			fx.unbindLoop(loopCtlFD, loopFD, loopIndex)
			loopFD = -1
		}
		if createdMount.MountID != 0 && cleanupProvesOwnedObject(outerFD, spec.BackingFileName, backingFD, createdMount) {
			_ = unix.Unlinkat(outerFD, spec.BackingFileName, 0)
		}
	}()

	// Phase 1: backing file.
	raw, err := readRecord(resDir, "backing.json")
	switch {
	case err == nil:
		var rec backingRecord
		if json.Unmarshal(raw, &rec) != nil || !bytes.Equal(raw, canonical(rec)) {
			recordAllocHold(resDir, spec, "backing_record_corrupt")
			return zero, ErrHeld
		}
		fd, err := unix.Openat2(outerFD, spec.BackingFileName, &unix.OpenHow{
			Flags:   unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
		})
		if err != nil || fx.verifyFile(fd, rec, spec.AllocatedBytes, fsUUID) != nil {
			if fd >= 0 {
				_ = unix.Close(fd)
			}
			recordAllocHold(resDir, spec, "backing_identity_mismatch_requires_reconciliation")
			return zero, ErrHeld
		}
		backingRec, backingFD, backingRecorded = rec, fd, true
	case errors.Is(err, errRecordAbsent):
		if prepared != nil {
			return zero, ErrHeld
		}
		fd, mount, createErr := prepareBacking(ctx, outerFD, spec, fsUUID, fx, minFreeBytes)
		if createErr != nil {
			recordAllocHold(resDir, spec, classifyAllocError(createErr))
			return zero, ErrHeld
		}
		backingRec = backingRecord{BackingFile: mount}
		if writeRecord(resDir, "backing.json", canonical(backingRec)) != nil {
			_ = unix.Close(fd)
			backingFD = -1
			recordAllocHold(resDir, spec, "backing_record_write_failed")
			return zero, ErrHeld
		}
		backingFD, backingRecorded, createdMount = fd, true, mount
	default:
		return zero, ErrHeld
	}

	// Phase 2: loop binding.
	raw, err = readRecord(resDir, "bound.json")
	boundRec := loopBindingRecord{}
	boundKnown := false
	if err == nil {
		if json.Unmarshal(raw, &boundRec) != nil {
			recordAllocHold(resDir, spec, "binding_record_corrupt")
			return zero, ErrHeld
		}
		if ok, seq, verifyErr := fx.loopBoundTo(boundRec.LoopIndex, backingRec); verifyErr != nil {
			recordAllocHold(resDir, spec, classifyAllocError(verifyErr))
			return zero, ErrHeld
		} else if ok {
			loopIndex, diskSeq = boundRec.LoopIndex, seq
			boundKnown = true
		}
	} else if !errors.Is(err, errRecordAbsent) {
		return zero, ErrHeld
	}
	if !boundKnown {
		// A previous process may have bound the loop and died before the
		// binding record was durable. Prove and adopt the exact original
		// binding, or prove no binding survives; only then bind fresh. Never
		// bind a second device while the first outcome is unknown.
		if idx, seq, found, findErr := fx.findBoundLoop(backingRec); findErr != nil {
			recordAllocHold(resDir, spec, "binding_scan_incomplete_requires_reconciliation")
			return zero, ErrHeld
		} else if found {
			loopIndex, diskSeq = idx, seq
			if err := fx.writeBindingRecord(resDir, loopBindingRecord{LoopIndex: loopIndex, DiskSequence: diskSeq}); err != nil {
				recordAllocHold(resDir, spec, "binding_record_write_failed")
				return zero, ErrHeld
			}
			boundKnown = true
		}
	}
	if !boundKnown {
		idx, seq, ctlFD, lfd, bindErr := fx.bindLoop(ctx, backingFD)
		if bindErr != nil {
			recordAllocHold(resDir, spec, classifyAllocError(bindErr))
			return zero, ErrHeld
		}
		loopIndex, diskSeq, loopCtlFD, loopFD = idx, seq, ctlFD, lfd
		if err := fx.writeBindingRecord(resDir, loopBindingRecord{LoopIndex: loopIndex, DiskSequence: diskSeq}); err != nil {
			// The binding was created by THIS attempt against the verified
			// backing identity, so its ownership is proven and it is unwound
			// here instead of leaking an unrecorded loop for the resuming
			// call, which would otherwise bind a second index and strand this
			// one. The crash boundary between bind and record write leaves the
			// same state: no binding record, no live binding.
			fx.unbindLoop(loopCtlFD, loopFD, loopIndex)
			loopFD = -1
			recordAllocHold(resDir, spec, "binding_record_write_failed")
			return zero, ErrHeld
		}
	}

	// Phase 3: optional dm-linear target with the deterministic name+UUID.
	var dm nativeidentity.DirDeviceMapper
	mountMajor, mountMinor := uint32(7), loopIndex
	if spec.UseDeviceMapper {
		dmName, dmUUID := deterministicDMIdentity(spec)
		raw, err := readRecord(resDir, "dm.json")
		switch {
		case err == nil:
			var rec dmRecord
			if json.Unmarshal(raw, &rec) != nil || !bytes.Equal(raw, canonical(rec)) {
				recordAllocHold(resDir, spec, "dm_record_corrupt")
				return zero, ErrHeld
			}
			present, verifyErr := fx.verifyDM(rec.DeviceMapper, loopIndex)
			if verifyErr != nil {
				recordAllocHold(resDir, spec, classifyAllocError(verifyErr))
				return zero, ErrHeld
			}
			if present {
				dm = rec.DeviceMapper
			} else if dm, err = fx.createDM(dmName, dmUUID, loopIndex, spec.AllocatedBytes/512); err != nil {
				recordAllocHold(resDir, spec, classifyAllocError(err))
				return zero, ErrHeld
			} else if err := replaceRecord(resDir, "dm.json", canonical(dmRecord{DeviceMapper: dm})); err != nil {
				recordAllocHold(resDir, spec, "dm_record_write_failed")
				return zero, ErrHeld
			}
		case errors.Is(err, errRecordAbsent):
			// Crash between creation and the record: adopt by exact name+UUID
			// or recreate deterministically; never trust caller device numbers.
			if looked, present, lookErr := fx.lookupDM(dmName, dmUUID, loopIndex, spec.AllocatedBytes/512); lookErr != nil {
				recordAllocHold(resDir, spec, classifyAllocError(lookErr))
				return zero, lookErr
			} else if present {
				dm = looked
			} else if dm, err = fx.createDM(dmName, dmUUID, loopIndex, spec.AllocatedBytes/512); err != nil {
				recordAllocHold(resDir, spec, classifyAllocError(err))
				return zero, ErrHeld
			}
			if writeRecord(resDir, "dm.json", canonical(dmRecord{DeviceMapper: dm})) != nil {
				recordAllocHold(resDir, spec, "dm_record_write_failed")
				return zero, ErrHeld
			}
		default:
			return zero, ErrHeld
		}
		mountMajor, mountMinor = dm.DeviceMajor, dm.DeviceMinor
	}

	// Reserve the loop index before any mount mutation: a reservation held by
	// a different allocation must refuse before further physical state exists.
	loopLock, err := acquireAllocLoopReservation(spec.LoopReservationDir, spec.AllocationID, loopIndex, diskSeq, boot)
	if err != nil {
		recordAllocHold(resDir, spec, classifyAllocError(err))
		return zero, ErrHeld
	}
	defer loopLock.Close()

	// Phase 4: private mount.
	mountDevice := fmt.Sprintf("/dev/loop%d", loopIndex)
	if spec.UseDeviceMapper {
		mountDevice = fmt.Sprintf("/dev/dm-%d", dm.DeviceMinor)
	}
	isMount, ours, err := fx.sourceMount(spec.SourceDirectory, mountMajor, mountMinor)
	if err != nil {
		recordAllocHold(resDir, spec, classifyAllocError(err))
		return zero, ErrHeld
	}
	switch {
	case isMount && ours:
		// Already mounted on our exact device from an interrupted attempt.
	case isMount:
		recordAllocHold(resDir, spec, "source_mount_foreign_requires_reconciliation")
		return zero, ErrHeld
	default:
		if err := fx.mountSource(mountDevice, spec.SourceDirectory); err != nil {
			recordAllocHold(resDir, spec, classifyAllocError(err))
			return zero, ErrHeld
		}
	}

	sourceMount, err := fx.statxSource(spec.SourceDirectory)
	if err != nil {
		recordAllocHold(resDir, spec, classifyAllocError(err))
		return zero, ErrHeld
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
		MountNamespaceInode: mntNSInode,
		BackingDirectory:    backingDirMount,
		BackingFile:         backingRec.BackingFile,
		SourceDirectory:     sourceMount,
		LoopIndex:           loopIndex,
		DiskSequence:        diskSeq,
		DeviceMapper:        dm,
		FilesystemUUID:      fsUUID,
		AllocatedBytes:      spec.AllocatedBytes,
		StorageLayout:       spec.StorageLayout,
	}
	paths := remotedisktelemetry.GuardedDirPaths{
		BackingDirectory: spec.BackingDirectory,
		BackingFile:      filepath.Join(spec.BackingDirectory, spec.BackingFileName),
		SourceDirectory:  spec.SourceDirectory,
	}
	if !alloc.Valid() {
		recordAllocHold(resDir, spec, "allocation_identity_invalid")
		return zero, ErrHeld
	}
	if err := fx.probe(ctx, alloc, paths); err != nil {
		recordAllocHold(resDir, spec, classifyAllocError(err))
		return zero, ErrHeld
	}
	res := AllocationResult{
		Allocation:   alloc,
		Paths:        paths,
		ReservedAt:   time.Now().UTC(),
		DeviceMapper: spec.UseDeviceMapper,
	}
	if err := writeRecord(resDir, "reservation.json", canonical(res)); err != nil {
		recordAllocHold(resDir, spec, "reservation_record_write_failed")
		return zero, ErrHeld
	}
	committed = true
	return res, nil
}

func deterministicDMIdentity(spec AllocateSpec) (string, string) {
	prefix := spec.DMNamePrefix
	if prefix == "" {
		prefix = "garm-dir"
	}
	return fmt.Sprintf("%s-%s", prefix, spec.AllocationID[:16]), fmt.Sprintf("GARM-DIR-%s", spec.AllocationID[:32])
}

func classifyAllocError(err error) string {
	switch {
	case err == nil:
		return "allocate_failed"
	case errors.Is(err, errBackingHeadroom):
		return "backing_headroom_unavailable"
	case errors.Is(err, errExists):
		return "backing_exists_requires_reconciliation"
	case remotedisktelemetry.IsBusyError(err):
		return "storage_busy"
	case errors.Is(err, remotedisktelemetry.ErrGuardedDirFenceLost):
		return "policy_continuity_lost"
	case errors.Is(err, remotedisktelemetry.ErrGuardedDirIdentityMismatch):
		return "storage_identity_mismatch"
	case errors.Is(err, remotedisktelemetry.ErrGuardedDirUnreclaimed):
		return "storage_unreclaimed"
	case errors.Is(err, remotedisktelemetry.ErrGuardedDirObservation):
		return "storage_observation_incomplete"
	default:
		return "allocate_failed"
	}
}

func recordAllocHold(resDir *os.File, spec AllocateSpec, reason string) {
	_ = replaceRecord(resDir, "hold.json", canonical(HoldRecord{
		Reason:     reason,
		Operation:  "allocate:" + spec.AllocationID,
		RecordedAt: time.Now().UTC(),
	}))
}

// acquireAllocLoopReservation reserves a loop index for one in-flight
// allocation. Unlike the commissioned platform lock (which binds the final
// allocation digest), the pre-publish allocation identity legitimately evolves
// across crash-resume attempts (a re-bind reports a fresh disk sequence, a
// recreated dm reports a fresh identity), so the record is keyed by the stable
// AllocationID and replaced with the current disk sequence. A record for a
// DIFFERENT allocation refuses the reservation.
func acquireAllocLoopReservation(dir, allocationID string, loopIndex uint32, diskSeq uint64, bootID string) (*os.File, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" || !validHash(allocationID) {
		return nil, ErrPlatformBoundary
	}
	dfd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, ErrPlatformBoundary
	}
	defer unix.Close(dfd)
	var dst unix.Stat_t
	if unix.Fstat(dfd, &dst) != nil || dst.Mode != unix.S_IFDIR|0700 || dst.Uid != uint32(os.Geteuid()) {
		return nil, ErrPlatformBoundary
	}
	name := fmt.Sprintf("loop-%d.lock", loopIndex)
	fd, err := unix.Openat2(dfd, name, &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_CREAT | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Mode:    0600,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, ErrPlatformBoundary
	}
	f := os.NewFile(uintptr(fd), name)
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = f.Close()
		return nil, ErrPlatformBoundary
	}
	rec := struct {
		AllocationID string `json:"allocation_id"`
		BootID       string `json:"boot_id"`
		LoopIndex    uint32 `json:"loop_index"`
		DiskSequence uint64 `json:"disk_sequence"`
	}{AllocationID: allocationID, BootID: bootID, LoopIndex: loopIndex, DiskSequence: diskSeq}
	want, err := json.Marshal(rec)
	if err != nil {
		_ = f.Close()
		return nil, ErrPlatformBoundary
	}
	existing, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(existing) > 4096 {
		_ = f.Close()
		return nil, ErrPlatformBoundary
	}
	if len(existing) > 0 {
		var prior struct {
			AllocationID string `json:"allocation_id"`
			BootID       string `json:"boot_id"`
			LoopIndex    uint32 `json:"loop_index"`
			DiskSequence uint64 `json:"disk_sequence"`
		}
		if json.Unmarshal(bytes.TrimSpace(existing), &prior) != nil || prior.AllocationID != allocationID ||
			prior.BootID != bootID || prior.LoopIndex != loopIndex {
			_ = f.Close()
			return nil, ErrPlatformBoundary
		}
		if err := f.Truncate(0); err != nil {
			_ = f.Close()
			return nil, ErrPlatformBoundary
		}
	}
	if _, err := f.WriteAt(want, 0); err != nil || f.Sync() != nil {
		_ = f.Close()
		return nil, ErrPlatformBoundary
	}
	_ = unix.Fsync(dfd)
	return f, nil
}

var errBootMismatch = errors.New("allocation intent binds a different boot generation")

func loadOrCreateIntent(resDir *os.File, spec AllocateSpec, bootID string) (string, error) {
	raw, err := readRecord(resDir, "intent.json")
	if err == nil {
		var in allocationIntent
		if json.Unmarshal(raw, &in) != nil || !bytes.Equal(raw, canonical(in)) || !bytes.Equal(canonical(in.Spec), canonical(spec)) {
			return "", ErrHeld
		}
		if in.BootID != bootID {
			return "", errBootMismatch
		}
		return in.FilesystemUUID, nil
	}
	if !errors.Is(err, errRecordAbsent) {
		return "", ErrHeld
	}
	fsUUID, err := randomUUIDv4()
	if err != nil {
		return "", err
	}
	if err := writeRecord(resDir, "intent.json", canonical(allocationIntent{Spec: spec, FilesystemUUID: fsUUID, BootID: bootID, StartedAt: time.Now().UTC()})); err != nil {
		return "", ErrHeld
	}
	return fsUUID, nil
}
