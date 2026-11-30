package remotedisktelemetry

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// incusDirectoryPath is a topology constraint, not authority for the path.
// The supported layout uses an independently reviewed Incus state directory
// and the daemon's live dir-pool source. Do not normalize an ambiguous path
// or follow symlinks to make it fit the reviewed layout.
func incusDirectoryPath(p string) bool {
	return len(p) > 1 && len(p) < 4096 && filepath.IsAbs(p) && filepath.Clean(p) == p &&
		utf8.ValidString(p) && !containsControlRune(p)
}

func containsControlRune(p string) bool {
	for _, r := range p {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return true
		}
	}
	return false
}

func openIncusDirectory(p string) (*os.File, bool) {
	if !incusDirectoryPath(p) {
		return nil, false
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, p, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		// Unsupported kernel, missing mount and symlink routes remain unknown.
		return nil, false
	}
	return os.NewFile(uintptr(fd), "incus-directory-observation"), true
}

func incusExt4Directory(dir *os.File, review localReview) bool {
	var fs unix.Statfs_t
	var st unix.Statx_t
	const flags = unix.AT_EMPTY_PATH | unix.AT_SYMLINK_NOFOLLOW | unix.AT_STATX_DONT_SYNC
	const mask = unix.STATX_TYPE | unix.STATX_INO
	raw, err := dir.SyscallConn()
	if err != nil {
		return false
	}
	match := false
	err = raw.Control(func(fd uintptr) {
		match = unix.Fstatfs(int(fd), &fs) == nil && fs.Type == unix.EXT4_SUPER_MAGIC &&
			unix.Statx(int(fd), "", flags, mask, &st) == nil && st.Mask&mask == mask &&
			st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Ino == review.inode &&
			st.Dev_major == review.scope.DeviceMajor && st.Dev_minor == review.scope.DeviceMinor
	})
	return err == nil && match
}

func incusCanonicalMount(dir *os.File, review localReview) (localHeldMount, bool) {
	raw, err := dir.SyscallConn()
	if err != nil {
		return localHeldMount{}, false
	}
	var mount localHeldMount
	var ok bool
	err = raw.Control(func(fd uintptr) {
		mount, ok = readLocalHeldMount(int(fd), review)
	})
	return mount, ok && err == nil
}

// currentIncusPoolDirectory links already independently authenticated Incus
// route evidence to the held directory in this mount namespace. This is not
// a route resolver and does not make review/config source strings trustworthy.
// The stock v7.0.2 dir driver binds an external source onto the canonical
// storage-pools/<pool> mount; an external source must match the bound inode
// and device, while its own mount ID naturally differs. Only the canonical
// path's unique mount ID must match the held mount ID. A held FD by itself
// can survive a shadow/replacement bind and must never prove current custody.
func currentIncusPoolDirectory(ctx context.Context, dir *os.File, review localReview, daemonRoot, source string) bool {
	if ctx == nil || dir == nil || !review.scope.Valid() || !localLeaseCurrent(ctx) ||
		!time.Now().UTC().Before(review.until) || !incusDirectoryPath(daemonRoot) || !incusDirectoryPath(source) {
		return false
	}
	canonical := filepath.Join(daemonRoot, "storage-pools", review.scope.StoragePool)
	if source != canonical && (source == daemonRoot || strings.HasPrefix(source, daemonRoot+"/")) {
		return false
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !currentLocalDirectoryMount(ctx, dir, review) || !incusExt4Directory(dir, review) {
		return false
	}
	first, firstOK := incusCanonicalMount(dir, review)
	if !firstOK {
		return false
	}

	checkPaths := func() bool {
		live, ok := openIncusDirectory(canonical)
		if !ok {
			return false
		}
		defer live.Close()
		if now, ok := incusCanonicalMount(live, review); !ok || now != first || !incusExt4Directory(live, review) {
			return false
		}
		if source == canonical {
			return true
		}
		external, ok := openIncusDirectory(source)
		if !ok {
			return false
		}
		defer external.Close()
		return incusExt4Directory(external, review)
	}

	if !checkPaths() || !currentLocalDirectoryMount(ctx, dir, review) || !checkPaths() {
		return false
	}
	last, lastOK := incusCanonicalMount(dir, review)
	return lastOK && last == first && localLeaseCurrent(ctx)
}
