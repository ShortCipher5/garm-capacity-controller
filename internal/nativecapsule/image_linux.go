//go:build linux

package nativecapsule

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeimage"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
	"golang.org/x/sys/unix"
)

const runtimeImageRoot = "/run/garm/image/root"

// RuntimeImage holds the read-only loop device and mount of the reviewed
// runtime image. Only the trusted owner opens the block device, before the
// device filter is installed. None of these descriptors reaches nspawn.
type RuntimeImage struct {
	backing        *os.File
	loop           *os.File
	root           *os.File
	fileID         unix.Stat_t
	device         uint64
	inode          uint64
	mountID        uint64
	sha256         string
	manifestSHA256 string
}

// VerifyInventory joins the reviewed manifest to this exact mounted image.
// The same kernel backing must remain held throughout the read.
func (i *RuntimeImage) VerifyInventory(ctx context.Context, manifestPath, manifestSHA256 string) error {
	if !i.check() || i.manifestSHA256 != "" || nativeimage.CheckMountedRuntime(ctx, runtimeImageRoot, manifestPath, manifestSHA256) != nil || !i.check() {
		return ErrCapsule
	}
	i.manifestSHA256 = manifestSHA256
	return nil
}

// PrepareRuntimeImage never adopts an old loop or mount. The host artifact
// birth latch already exists before this operation. An error preserves it.
func PrepareRuntimeImage(ctx context.Context, artifacts nativezfs.HostArtifactRoot) (*RuntimeImage, error) {
	paths, err := artifacts.Paths(ctx)
	if err != nil || os.Geteuid() != 0 {
		return nil, ErrCapsule
	}
	backing, err := pinned(paths.Image, artifacts.ImageSHA256(), 16<<30, false)
	if err != nil {
		return nil, err
	}
	image := &RuntimeImage{backing: backing, sha256: artifacts.ImageSHA256()}
	ok := false
	defer func() {
		if !ok {
			image.Close()
		}
	}()
	if unix.Fstat(int(backing.Fd()), &image.fileID) != nil ||
		secure("/run/garm", true) != nil || os.Mkdir(filepath.Dir(runtimeImageRoot), 0700) != nil ||
		os.Mkdir(runtimeImageRoot, 0700) != nil || syncDir(filepath.Dir(runtimeImageRoot)) != nil {
		return nil, ErrCapsule
	}
	control, err := openLoopControl()
	if err != nil {
		return nil, ErrCapsule
	}
	defer unix.Close(control)
	number, err := unix.IoctlRetInt(control, unix.LOOP_CTL_GET_FREE)
	if err != nil || number < 0 {
		return nil, ErrCapsule
	}
	path := "/dev/loop" + strconv.Itoa(number)
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrCapsule
	}
	image.loop = os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFBLK || st.Uid != 0 ||
		unix.Major(st.Rdev) != 7 || unix.Minor(st.Rdev) != uint32(number) || ctx.Err() != nil {
		return nil, ErrCapsule
	}
	image.device = st.Rdev
	cfg := unix.LoopConfig{Fd: uint32(backing.Fd()), Info: unix.LoopInfo64{Flags: unix.LO_FLAGS_READ_ONLY | unix.LO_FLAGS_AUTOCLEAR}}
	if unix.IoctlLoopConfigure(fd, &cfg) != nil || !image.checkLoop() || ctx.Err() != nil {
		return nil, ErrCapsule
	}
	// A read-only mount alone can replay an ext4 journal. noload prevents
	// replay and the kernel loop device independently refuses writes.
	if unix.Mount("/proc/self/fd/"+strconv.Itoa(fd), runtimeImageRoot, "ext4",
		unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, "noload") != nil {
		return nil, ErrCapsule
	}
	root, err := openMountRoot(runtimeImageRoot)
	if err != nil {
		return nil, ErrCapsule
	}
	image.root = root
	var rootStat unix.Statx_t
	if unix.Statx(int(root.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_INO|unix.STATX_MNT_ID_UNIQUE, &rootStat) != nil ||
		rootStat.Mask&unix.STATX_MNT_ID_UNIQUE == 0 {
		return nil, ErrCapsule
	}
	image.inode, image.mountID = rootStat.Ino, rootStat.Mnt_id
	if !image.checkRoot(root, true) || ctx.Err() != nil {
		return nil, ErrCapsule
	}
	ok = true
	return image, nil
}

func openLoopControl() (int, error) {
	fd, err := unix.Open("/dev/loop-control", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, ErrCapsule
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR ||
		st.Uid != 0 || unix.Major(st.Rdev) != 10 || unix.Minor(st.Rdev) != 237 {
		unix.Close(fd)
		return -1, ErrCapsule
	}
	return fd, nil
}

func openMountRoot(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func loopMatches(info *unix.LoopInfo64, backing unix.Stat_t) bool {
	const flags = unix.LO_FLAGS_READ_ONLY | unix.LO_FLAGS_AUTOCLEAR
	return info != nil && info.Device == backing.Dev && info.Inode == backing.Ino &&
		info.Offset == 0 && info.Sizelimit == 0 && info.Encrypt_type == 0 && info.Flags == flags
}

func (i *RuntimeImage) checkLoop() bool {
	info, err := unix.IoctlLoopGetStatus64(int(i.loop.Fd()))
	return err == nil && loopMatches(info, i.fileID)
}

func (i *RuntimeImage) checkRoot(root *os.File, host bool) bool {
	var fs unix.Statfs_t
	var st unix.Statx_t
	fd := int(root.Fd())
	const flags = unix.ST_RDONLY | unix.ST_NOSUID | unix.ST_NODEV
	return unix.Fstatfs(fd, &fs) == nil && fs.Type == unix.EXT4_SUPER_MAGIC &&
		fs.Flags&flags == flags && unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_INO|unix.STATX_MNT_ID_UNIQUE, &st) == nil &&
		st.Mask&unix.STATX_MNT_ID_UNIQUE != 0 && st.Ino == i.inode &&
		unix.Mkdev(st.Dev_major, st.Dev_minor) == i.device && (!host || st.Mnt_id == i.mountID)
}

func (i *RuntimeImage) check() bool {
	if i == nil || i.root == nil || i.loop == nil || !i.checkLoop() || !i.checkRoot(i.root, true) {
		return false
	}
	current, err := openMountRoot(runtimeImageRoot)
	if err != nil {
		return false
	}
	defer current.Close()
	return i.checkRoot(current, true)
}

func (i *RuntimeImage) checkProcessRoot(pid int) bool {
	if pid <= 1 || !i.check() {
		return false
	}
	root, err := openMountRoot(fmt.Sprintf("/proc/%d/root", pid))
	if err != nil {
		return false
	}
	defer root.Close()
	return i.checkRoot(root, false)
}

// Close drops descriptors only. It never unmounts or clears the artifact latch.
func (i *RuntimeImage) Close() {
	for _, f := range []*os.File{i.root, i.loop, i.backing} {
		if f != nil {
			f.Close()
		}
	}
}
