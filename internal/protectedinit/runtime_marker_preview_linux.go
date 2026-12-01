//go:build linux

package protectedinit

import (
	"os"

	"golang.org/x/sys/unix"
)

const runtimeMarkerDir = "garm-capacity"
const runtimeMarkerName = ".protected-runner-layout"

// runtimeMarkerOwner pins the approved, already-open parent. A future boot
// caller must establish root ownership and the guest mount independently.
// This preview is uncalled by Boot and intentionally accepts no paths.
type runtimeMarkerOwner struct {
	UID, GID               uint32
	Device, Inode, MountID uint64
}

func runtimeMarkerFDIdentity(fd int) (unix.Stat_t, uint64, error) {
	var st unix.Stat_t
	var sx unix.Statx_t
	if unix.Fstat(fd, &st) != nil ||
		unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &sx) != nil ||
		sx.Mask&unix.STATX_MNT_ID == 0 || sx.Mnt_id == 0 {
		return unix.Stat_t{}, 0, ErrRefused
	}
	return st, sx.Mnt_id, nil
}

// createRuntimeMarkerPreview consumes the fresh fixed child once. It never
// adopts or replaces an existing entry. On uncertain failures, descriptors
// acquired here close, and the directory is left consumed; no unlink/retry.
// The caller retains the parent and must separately verify network readiness.
func createRuntimeMarkerPreview(run *os.File, want runtimeMarkerOwner) error {
	if run == nil || want.Inode == 0 || want.MountID == 0 {
		return ErrRefused
	}
	conn, err := run.SyscallConn()
	if err != nil {
		return ErrRefused
	}
	result := ErrRefused
	if err := conn.Control(func(raw uintptr) {
		result = createRuntimeMarkerAt(int(raw), want)
	}); err != nil {
		return ErrRefused
	}
	return result
}

func createRuntimeMarkerAt(parent int, want runtimeMarkerOwner) error {
	st, mount, err := runtimeMarkerFDIdentity(parent)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07022 != 0 ||
		st.Uid != want.UID || st.Gid != want.GID || uint64(st.Dev) != want.Device ||
		uint64(st.Ino) != want.Inode || mount != want.MountID {
		return ErrRefused
	}
	if unix.Mkdirat(parent, runtimeMarkerDir, 0700) != nil {
		return ErrRefused
	}
	child, err := unix.Openat(parent, runtimeMarkerDir, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ErrRefused
	}
	defer unix.Close(child)
	d, childMount, err := runtimeMarkerFDIdentity(child)
	if err != nil || childMount != mount || d.Dev != st.Dev || d.Uid != want.UID || d.Gid != want.GID ||
		d.Mode&unix.S_IFMT != unix.S_IFDIR || d.Mode&07777 != 0700 || !sameRuntimeMarkerEntry(parent, runtimeMarkerDir, d, 0700) {
		return ErrRefused
	}
	marker, err := unix.Openat(child, runtimeMarkerName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0444)
	if err != nil {
		return ErrRefused
	}
	defer unix.Close(marker)
	m, markerMount, err := runtimeMarkerFDIdentity(marker)
	if err != nil || markerMount != mount || m.Dev != st.Dev || m.Uid != want.UID || m.Gid != want.GID ||
		m.Mode&unix.S_IFMT != unix.S_IFREG || m.Nlink != 1 || m.Size != 0 ||
		unix.Fchmod(marker, 0444) != nil || unix.Fsync(marker) != nil ||
		!sameRuntimeMarkerEntry(child, runtimeMarkerName, m, 0444) || unix.Fsync(child) != nil ||
		!sameRuntimeMarkerEntry(parent, runtimeMarkerDir, d, 0700) || unix.Fsync(parent) != nil {
		return ErrRefused
	}
	return nil
}

func sameRuntimeMarkerEntry(fd int, name string, orig unix.Stat_t, mode uint32) bool {
	var now unix.Stat_t
	return unix.Fstatat(fd, name, &now, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		now.Dev == orig.Dev && now.Ino == orig.Ino && now.Uid == orig.Uid && now.Gid == orig.Gid &&
		now.Mode&unix.S_IFMT == orig.Mode&unix.S_IFMT && now.Mode&07777 == mode
}
