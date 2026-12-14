//go:build linux

package dircustody

import (
	"errors"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// commissionHostMountProbe measures only the locally configured filesystem
// paths in PID 1's mount view. A systemd read-only service mount namespace
// deliberately gets different mount IDs and read-only flags. Keep that
// filesystem protection for the HTTPS process, but do not attest its view
// as if it were the host. No mount namespace is entered, and only O_PATH
// descriptors are opened below the pinned host root.
func commissionHostMountProbe(p OnboardingProbe) (OnboardingProbe, func(), error) {
	var self, init unix.Stat_t
	if unix.Stat("/proc/self/ns/mnt", &self) != nil || unix.Stat("/proc/1/ns/mnt", &init) != nil {
		return p, nil, ErrHeld
	}
	if self.Dev == init.Dev && self.Ino == init.Ino {
		return p, func() {}, nil
	}
	fd, err := unix.Open("/proc/1/root", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return p, nil, ErrHeld
	}
	closeRoot := func() { _ = unix.Close(fd) }
	var after unix.Stat_t
	if unix.Stat("/proc/1/ns/mnt", &after) != nil || after.Dev != init.Dev || after.Ino != init.Ino {
		closeRoot()
		return p, nil, ErrHeld
	}
	return commissionMountProbeAt(p, fd), closeRoot, nil
}

func commissionMountProbeAt(p OnboardingProbe, root int) OnboardingProbe {
	open := func(path string) (int, error) {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return -1, ErrHeld
		}
		relative := strings.TrimPrefix(path, "/")
		if relative == "" {
			relative = "."
		}
		return unix.Openat2(root, relative, &unix.OpenHow{
			Flags:   unix.O_PATH | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
		})
	}
	p.CheckExt4RW = func(path string) (uint64, bool) {
		fd, err := open(path)
		if err != nil {
			return 0, false
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		var fs unix.Statfs_t
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Gid != 0 || st.Mode != unix.S_IFDIR|0700 ||
			unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY != 0 || fs.Frsize <= 0 {
			return 0, false
		}
		return fs.Bavail * uint64(fs.Frsize), true
	}
	p.StatDevice = func(path string) (uint64, bool) {
		fd, err := open(path)
		if err != nil {
			return 0, false
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil {
			return 0, false
		}
		return uint64(st.Dev), true
	}
	p.StatMount = func(path string) (MountIdentitySnapshot, error) {
		snap := MountIdentitySnapshot{Path: path}
		fd, err := open(path)
		if errors.Is(err, unix.ENOENT) {
			return snap, nil
		}
		if err != nil {
			return snap, err
		}
		defer unix.Close(fd)
		const mask = unix.STATX_TYPE | unix.STATX_INO | unix.STATX_MNT_ID_UNIQUE
		var st unix.Statx_t
		if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, mask, &st); err != nil {
			return snap, err
		}
		if st.Mask&mask != mask || st.Mnt_id == 0 || st.Ino == 0 {
			return snap, ErrHeld
		}
		snap.Exists, snap.MountID, snap.Inode = true, st.Mnt_id, st.Ino
		snap.DeviceMajor, snap.DeviceMinor = st.Dev_major, st.Dev_minor
		return snap, nil
	}
	return p
}
