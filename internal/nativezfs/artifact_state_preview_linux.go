//go:build linux

package nativezfs

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

// OpenHeldStateForProvisioningPreview returns owned, read-only descriptors
// duplicated from the held original artifact root and its fixed state child.
// It accepts no path or replacement mount. The preview owner must inherit the
// artifact object's live scope and close both descriptors; this is no write or
// activation authority. No installed path uses this preview accessor.
func (b HostArtifactRoot) OpenHeldStateForProvisioningPreview(ctx context.Context) (*os.File, *os.File, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, ErrRefused
	}
	if _, err := b.Observe(ctx); err != nil || b.state == nil {
		return nil, nil, ErrRefused
	}
	s := b.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.root == nil || ctx.Err() != nil {
		return nil, nil, ErrRefused
	}
	root, err := unix.FcntlInt(s.root.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, nil, ErrRefused
	}
	state, err := unix.Openat2(root, "state", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		unix.Close(root)
		return nil, nil, ErrRefused
	}
	a, aOK := previewStateDirectory(root, s.mountID)
	p, pOK := previewStateDirectory(state, s.mountID)
	if !aOK || !pOK || a.Dev != p.Dev || a.Ino == p.Ino || ctx.Err() != nil {
		unix.Close(state)
		unix.Close(root)
		return nil, nil, ErrRefused
	}
	return os.NewFile(uintptr(root), "held-artifact-root"), os.NewFile(uintptr(state), "held-artifact-state"), nil
}

func previewStateDirectory(fd int, expectedMount uint64) (unix.Stat_t, bool) {
	var st unix.Stat_t
	var mount unix.Statx_t
	ok := expectedMount != 0 && unix.Fstat(fd, &st) == nil && st.Uid == 0 && st.Gid == 0 && st.Mode&unix.S_IFMT == unix.S_IFDIR &&
		st.Mode&07777 == 0700 && st.Nlink > 0 &&
		unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID|unix.STATX_INO, &mount) == nil &&
		mount.Mask&(unix.STATX_MNT_ID|unix.STATX_INO) == (unix.STATX_MNT_ID|unix.STATX_INO) &&
		mount.Mnt_id == expectedMount && mount.Ino == st.Ino
	return st, ok
}
