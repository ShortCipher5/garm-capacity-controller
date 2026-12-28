//go:build linux

package dirphysicalinventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeimage"
	"golang.org/x/sys/unix"
)

type medium = dircustody.FixedMedium

func fixedStat(path string, kind uint32) (unix.Statx_t, error) {
	var st unix.Statx_t
	const mask = unix.STATX_BASIC_STATS | unix.STATX_MNT_ID_UNIQUE
	if managedgarm.ValidateSupervisorFilePath(path) != nil || unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, mask, &st) != nil || st.Mask&mask != mask || uint32(st.Mode)&unix.S_IFMT != kind || st.Uid != 0 || st.Gid != 0 || st.Mode&0022 != 0 {
		return st, held
	}
	return st, nil
}

func verifyBinding(m medium) (unix.Statx_t, error) {
	root, err := fixedStat(m.Root.Path, unix.S_IFDIR)
	if err != nil || root.Mnt_id != m.Root.MountID || root.Ino != m.Root.Inode || root.Dev_major != 7 || root.Dev_minor != m.Loop {
		return root, held
	}
	b, err := fixedStat(m.Backing, unix.S_IFREG)
	if err != nil || b.Nlink != 1 || b.Ino != m.Inode || unix.Mkdev(b.Dev_major, b.Dev_minor) != m.Device || b.Dev_major == 7 {
		return b, held
	}
	fd, err := unix.Open(fmt.Sprintf("/dev/loop%d", m.Loop), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return b, held
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFBLK || uint64(st.Rdev) != unix.Mkdev(7, m.Loop) {
		return b, held
	}
	info, err := unix.IoctlLoopGetStatus64(fd)
	seq, e := bounded(fmt.Sprintf("/sys/block/loop%d/diskseq", m.Loop), 64)
	if err != nil || e != nil || strings.TrimSuffix(string(seq), "\n") != strconv.FormatUint(m.DiskSequence, 10) || !loopMatches(m, info) {
		return b, held
	}
	return b, nil
}

func loopMatches(m medium, info *unix.LoopInfo64) bool {
	return info != nil && info.Number == m.Loop && info.Device == m.Device && info.Inode == m.Inode && info.Flags == m.LoopFlags && info.Flags & ^uint32(unix.LO_FLAGS_READ_ONLY|unix.LO_FLAGS_AUTOCLEAR|unix.LO_FLAGS_DIRECT_IO) == 0 && info.Offset == 0 && info.Sizelimit == 0 && info.Encrypt_type == 0
}

func measureFixed(ctx context.Context, m medium, native, stage, lxc string) error {
	before, err := verifyBinding(m)
	if err != nil {
		return held
	}
	if m.Role == "runtime" {
		manifest, err := nativeimage.CheckMountedDirCapsuleRuntime(ctx, m.Root.Path, m.Manifest, m.ManifestSHA)
		if err != nil || manifest.LXCVersion != lxc || manifest.Files["usr/libexec/incus/incusd"].SHA256 != native || manifest.Files[nativeimage.DirCapsuleStage].SHA256 != stage || before.Size != uint64(manifest.SizeMiB)<<20 {
			return held
		}
		if verifyImage(ctx, m, before.Size) != nil {
			return held
		}
	} else if managedgarm.VerifyRetainedMedia(m.Admin, m.Role, m.IntentSHA, unix.Mkdev(7, m.Loop), m.IntentInode, m.DatabaseInode, m.BaseInodes) != nil {
		return held
	}
	after, err := verifyBinding(m)
	if err != nil || before.Mnt_id != after.Mnt_id || before.Size != after.Size || m.Role == "runtime" && (before.Ctime != after.Ctime || before.Mtime != after.Mtime) {
		return held
	}
	return ctx.Err()
}

func verifyImage(ctx context.Context, m medium, size uint64) error {
	f, err := os.OpenFile(m.Backing, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return held
	}
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || uint64(st.Dev) != m.Device || st.Ino != m.Inode || st.Mode&unix.S_IFMT != unix.S_IFREG || uint64(st.Size) != size {
		return held
	}
	h := sha256.New()
	buf := make([]byte, 1<<20)
	for size > 0 {
		if ctx.Err() != nil {
			return held
		}
		n, err := io.ReadFull(f, buf[:min(size, uint64(len(buf)))])
		if err != nil {
			return held
		}
		h.Write(buf[:n])
		size -= uint64(n)
	}
	if hex.EncodeToString(h.Sum(nil)) != m.ImageSHA {
		return held
	}
	return nil
}
