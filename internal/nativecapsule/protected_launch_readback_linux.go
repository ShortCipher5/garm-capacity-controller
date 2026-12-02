//go:build linux

package nativecapsule

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedinit"
	"golang.org/x/sys/unix"
)

const launchRecordMaxBytes = 512
const launchPathRules = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV

// ReadProtectedLaunchIntent reads only the fixed launch intent in the
// retained original guest's filesystem. Its expected resource ID is supplied
// by the already authenticated native API handle, never a caller path, and
// the caller must separately check exact verified bootstrap/registration.
// A successful read cannot establish that this listener ever ran a job.
func (c CounterIdentity) ReadProtectedLaunchIntent(ctx context.Context, resourceID string) (protectedinit.ListenerLaunchIntent, error) {
	fail := func() (protectedinit.ListenerLaunchIntent, error) {
		return protectedinit.ListenerLaunchIntent{}, ErrCapsule
	}
	if c.guest == nil || ctx == nil || ctx.Err() != nil || !launchResourceID(resourceID) {
		return fail()
	}
	s := c.guest
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owner == nil || s.owner.CheckScope(ctx) != nil || !c.currentLocked() {
		return fail()
	}
	base := fmt.Sprintf("/proc/%d", s.pid)
	uid, gid, err := guestLaunchOwners(base)
	if err != nil {
		return fail()
	}
	root, err := unix.Open(base+"/root", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail()
	}
	defer unix.Close(root)
	r, err := readFixedLaunchIntent(root, resourceID, uid, gid)
	if err != nil || !c.currentLocked() || ctx.Err() != nil {
		return fail()
	}
	again, err := unix.Open(base+"/root", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail()
	}
	defer unix.Close(again)
	u2, g2, err := guestLaunchOwners(base)
	if err != nil || uid != u2 || gid != g2 || !sameLaunchRoot(root, again) ||
		!c.currentLocked() || ctx.Err() != nil || r.ObservedAt.After(time.Now().UTC()) {
		return fail()
	}
	return r, nil
}

func guestLaunchOwners(base string) (uid, gid uint32, err error) {
	// Read kernel-owned mappings for an isolated guest, not Incus config
	// strings and not literal host UID 0. This must work with existing
	// privilege only; no user namespace switching or map substitution.
	uidRaw, uerr := guestRead(base+"/uid_map", 4096)
	gidRaw, gerr := guestRead(base+"/gid_map", 4096)
	uid, uok := launchRootMap(uidRaw)
	gid, gok := launchRootMap(gidRaw)
	if uerr != nil || gerr != nil || !uok || !gok {
		return 0, 0, ErrCapsule
	}
	return uid, gid, nil
}

func launchRootMap(raw []byte) (uint32, bool) {
	var root uint32
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) > 128 {
		return 0, false
	}
	const max = 1<<32 - 1
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return 0, false
		}
		first, err := strconv.ParseUint(fields[0], 10, 32)
		mapped, me := strconv.ParseUint(fields[1], 10, 32)
		count, ce := strconv.ParseUint(fields[2], 10, 32)
		if err != nil || me != nil || ce != nil || count == 0 || first+count > max || mapped+count > max {
			return 0, false
		}
		if mapped == 0 {
			return 0, false // no mapping to root in the reading namespace
		}
		if first == 0 {
			if root != 0 || mapped == 65534 {
				return 0, false
			}
			root = uint32(mapped)
		}
	}
	return root, root != 0
}

func sameLaunchRoot(a, b int) bool {
	var x, y unix.Statx_t
	const mask = unix.STATX_MNT_ID | unix.STATX_INO
	return sameFD(a, b) &&
		unix.Statx(a, "", unix.AT_EMPTY_PATH, mask, &x) == nil && x.Mask&mask == mask &&
		unix.Statx(b, "", unix.AT_EMPTY_PATH, mask, &y) == nil && y.Mask&mask == mask &&
		x.Mnt_id == y.Mnt_id
}

func launchResourceID(s string) bool {
	if len(s) != 36 || s == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if b != '-' {
				return false
			}
		} else if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return false
		}
	}
	return true
}

// readFixedLaunchIntent is a descriptor-only helper, including for tests.
// It does not derive authority from its root argument; only the retained
// original guest entry point can supply that authority.
func readFixedLaunchIntent(root int, resourceID string, uid, gid uint32) (protectedinit.ListenerLaunchIntent, error) {
	fail := func() (protectedinit.ListenerLaunchIntent, error) {
		return protectedinit.ListenerLaunchIntent{}, ErrCapsule
	}
	if !launchResourceID(resourceID) || !ownedLaunchDirectory(root, uid, gid, false) {
		return fail()
	}
	parent := root
	for i, name := range []string{"var", "lib", "garm-capacity", resourceID} {
		fd, err := unix.Openat2(parent, name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: launchPathRules})
		if err != nil {
			return fail()
		}
		defer unix.Close(fd)
		if !ownedLaunchDirectory(fd, uid, gid, i == 3) {
			return fail()
		}
		parent = fd
	}
	openRecord := func(flags uint64) (int, error) {
		return unix.Openat2(parent, protectedinit.ListenerLaunchIntentFile, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: launchPathRules})
	}
	// Reject special nodes before opening for data access. The file and
	// every parent must be controlled by the mapped protected guest root.
	pathfd, err := openRecord(unix.O_PATH)
	if err != nil {
		return fail()
	}
	defer unix.Close(pathfd)
	want, ok := ownedLaunchFile(pathfd, uid, gid)
	if !ok {
		return fail()
	}
	fd, err := openRecord(unix.O_RDONLY | unix.O_NONBLOCK)
	if err != nil {
		return fail()
	}
	file := os.NewFile(uintptr(fd), "protected launch intent")
	defer file.Close()
	got, ok := ownedLaunchFile(fd, uid, gid)
	if !ok || !sameLaunchFile(want, got) {
		return fail()
	}
	b, err := io.ReadAll(io.LimitReader(file, launchRecordMaxBytes+1))
	after, ok := ownedLaunchFile(fd, uid, gid)
	// Ignore read-side AccessTime only; mutation, replacement or hardlink
	// creation must not produce a positive canonical snapshot.
	if err != nil || !ok || !sameLaunchFile(got, after) || int64(len(b)) != got.Size {
		return fail()
	}
	reopened, err := openRecord(unix.O_PATH)
	if err != nil {
		return fail()
	}
	defer unix.Close(reopened)
	current, ok := ownedLaunchFile(reopened, uid, gid)
	if !ok || !sameLaunchFile(current, after) {
		return fail()
	}
	r, err := protectedinit.DecodeListenerLaunchIntent(b)
	if err != nil || r.ResourceID != resourceID {
		return fail()
	}
	return r, nil
}

func ownedLaunchDirectory(fd int, uid, gid uint32, private bool) bool {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uid || st.Gid != gid || st.Nlink == 0 ||
		st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07022 != 0 || st.Mode&0700 != 0700 {
		return false
	}
	return !private || st.Mode&07777 == 0700
}

func ownedLaunchFile(fd int, uid, gid uint32) (unix.Stat_t, bool) {
	var st unix.Stat_t
	ok := unix.Fstat(fd, &st) == nil && st.Uid == uid && st.Gid == gid && st.Nlink == 1 &&
		st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&07777 == 0600 && st.Size > 0 && st.Size <= launchRecordMaxBytes
	return st, ok
}

func sameLaunchFile(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.Mode == b.Mode &&
		a.Nlink == b.Nlink && a.Uid == b.Uid && a.Gid == b.Gid && a.Ctim == b.Ctim && a.Mtim == b.Mtim
}
