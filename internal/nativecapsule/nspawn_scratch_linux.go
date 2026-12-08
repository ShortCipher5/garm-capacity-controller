//go:build linux

package nativecapsule

import (
	"fmt"
	"io"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// NspawnScratchPath holds the pinned launcher's two mount tunnels. This service
// uses its own tmpfs so the tunnel paths have no host-global readers or writers.
const NspawnScratchPath = "/run/systemd/nspawn"

type nspawnScratch struct {
	device, mount uint64
}

type nspawnTunnels struct {
	incomingDevice, incomingRoot, exportDevice string
}

func observeNspawnScratch() (nspawnScratch, error) {
	if secure(NspawnScratchPath, true) != nil {
		return nspawnScratch{}, ErrCapsule
	}
	root, err := openMountRoot(NspawnScratchPath)
	if err != nil {
		return nspawnScratch{}, ErrCapsule
	}
	defer root.Close()
	fd := int(root.Fd())
	var st, parent, host unix.Stat_t
	var fs unix.Statfs_t
	var mount unix.Statx_t
	const restricted = unix.ST_NODEV | unix.ST_NOSUID | unix.ST_NOEXEC
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 ||
		unix.Stat(filepath.Dir(NspawnScratchPath), &parent) != nil || parent.Dev == st.Dev ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.TMPFS_MAGIC || fs.Flags&(restricted|unix.ST_RDONLY) != restricted ||
		unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID_UNIQUE, &mount) != nil ||
		mount.Mask&unix.STATX_MNT_ID_UNIQUE == 0 || mount.Mnt_id == 0 {
		return nspawnScratch{}, ErrCapsule
	}
	switch err := unix.Stat("/proc/1/root"+NspawnScratchPath, &host); err {
	case unix.ENOENT:
	case nil:
		if host.Dev == st.Dev {
			return nspawnScratch{}, ErrCapsule
		}
	default:
		return nspawnScratch{}, ErrCapsule
	}
	return nspawnScratch{st.Dev, mount.Mnt_id}, nil
}

func (s *Staged) observeNspawnTunnels() (nspawnTunnels, error) {
	actual, err := observeNspawnScratch()
	if err != nil || actual != s.scratch {
		return nspawnTunnels{}, ErrCapsule
	}
	incoming := "/propagate/" + s.birth.BirthID
	export, err := openMountRoot(filepath.Join(NspawnScratchPath, "unix-export", s.birth.BirthID))
	if err != nil {
		return nspawnTunnels{}, ErrCapsule
	}
	defer export.Close()
	var st unix.Stat_t
	var fs unix.Statfs_t
	const expected = unix.ST_RDONLY | unix.ST_NODEV | unix.ST_NOSUID | unix.ST_NOEXEC
	if _, err := export.Readdirnames(1); err != io.EOF {
		return nspawnTunnels{}, ErrCapsule
	}
	if unix.Fstat(int(export.Fd()), &st) != nil || st.Dev == actual.device ||
		unix.Fstatfs(int(export.Fd()), &fs) != nil || fs.Type != unix.TMPFS_MAGIC || fs.Flags&expected != expected {
		return nspawnTunnels{}, ErrCapsule
	}
	return nspawnTunnels{deviceNumber(actual.device), incoming, deviceNumber(st.Dev)}, nil
}

func deviceNumber(dev uint64) string {
	return fmt.Sprintf("%d:%d", unix.Major(dev), unix.Minor(dev))
}
