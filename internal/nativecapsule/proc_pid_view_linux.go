//go:build linux

package nativecapsule

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const procPIDFDInfoLimit = 4096

type procPIDViewKey struct{ dev, ino uint64 }

// qualifiedProcPIDView is local to the current owner process and borrows its
// independently authorized proc root. It cannot certify remote Incus origin,
// an allocation, or a job. There is no ambient proc fallback or runtime caller.
type qualifiedProcPIDView struct {
	root     *os.File
	key      procPIDViewKey
	ownerPID int
}

// qualifyProcPIDView checks an actual pidfd to the owner itself as seen by
// the held procfs instance. With an ancestor mount NSpid has multiple
// levels; a foreign view yields no positive matching PID. Equality of the
// numeric self link alone would not exclude all ancestor-number collisions.
func qualifyProcPIDView(ctx context.Context, root *os.File) (qualifiedProcPIDView, error) {
	var none qualifiedProcPIDView
	if ctx == nil || ctx.Err() != nil || root == nil {
		return none, ErrCapsule
	}
	pid := os.Getpid()
	conn, err := root.SyscallConn()
	if err != nil {
		return none, ErrCapsule
	}
	var key procPIDViewKey
	var matched bool
	err = conn.Control(func(fd uintptr) {
		var ok bool
		key, ok = readProcPIDViewKey(int(fd))
		matched = ok && heldProcSelfMatches(ctx, int(fd), key, pid)
	})
	if err != nil || !matched || ctx.Err() != nil {
		return none, ErrCapsule
	}
	return qualifiedProcPIDView{root: root, key: key, ownerPID: pid}, nil
}

// matchesGuestPID verifies that an independently held guest pidfd names the
// same numeric PID in this proc view. The caller must keep that pidfd live
// and exclusively owned through this call. No path or replacement process
// may be used in place of that descriptor.
func (v qualifiedProcPIDView) matchesGuestPID(ctx context.Context, guestPIDFD, guestPID int) bool {
	if ctx == nil || ctx.Err() != nil || v.root == nil || v.ownerPID != os.Getpid() ||
		guestPIDFD < 0 || guestPID <= 1 || guestPID == v.ownerPID || !pidLive(guestPIDFD) {
		return false
	}
	conn, err := v.root.SyscallConn()
	if err != nil {
		return false
	}
	matches := false
	err = conn.Control(func(fd uintptr) {
		if !heldProcSelfMatches(ctx, int(fd), v.key, v.ownerPID) || !pidLive(guestPIDFD) {
			return
		}
		matches = heldProcPIDFDMatches(ctx, int(fd), v.key, v.ownerPID, guestPIDFD, guestPID, false) &&
			pidLive(guestPIDFD)
	})
	return err == nil && matches && ctx.Err() == nil
}

func readProcPIDViewKey(fd int) (procPIDViewKey, bool) {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	var fs unix.Statfs_t
	var st unix.Stat_t
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_PATH != 0 ||
		unix.Fstatfs(fd, &fs) != nil || int64(fs.Type) != unix.PROC_SUPER_MAGIC ||
		unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Ino == 0 || st.Nlink == 0 {
		return procPIDViewKey{}, false
	}
	return procPIDViewKey{uint64(st.Dev), st.Ino}, true
}

func heldProcSelfMatches(ctx context.Context, root int, key procPIDViewKey, pid int) bool {
	before, ok := readProcPIDViewKey(root)
	if ctx.Err() != nil || !ok || before != key {
		return false
	}
	// Read the dynamic kernel link as data; the descriptor read that follows
	// uses only the already-known decimal numeric path, never follows self.
	var link [32]byte
	n, err := unix.Readlinkat(root, "self", link[:])
	if err != nil || n <= 0 || n >= len(link) || string(link[:n]) != strconv.Itoa(pid) || ctx.Err() != nil {
		return false
	}
	self, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return false
	}
	defer unix.Close(self)
	return pidLive(self) && heldProcPIDFDMatches(ctx, root, key, pid, self, pid, true) && pidLive(self)
}

func heldProcPIDFDMatches(ctx context.Context, root int, key procPIDViewKey, ownerPID, observedFD, wantPID int, self bool) bool {
	before, ok := readProcPIDViewKey(root)
	if ctx.Err() != nil || !ok || before != key || ownerPID <= 0 || observedFD < 0 || wantPID <= 0 {
		return false
	}
	path := fmt.Sprintf("%d/fdinfo/%d", ownerPID, observedFD)
	fd, err := unix.Openat2(root, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "held-pidfd-info")
	defer f.Close()
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || uint64(st.Dev) != key.dev ||
		unix.Fstatfs(fd, &fs) != nil || int64(fs.Type) != unix.PROC_SUPER_MAGIC || ctx.Err() != nil {
		return false
	}
	// Reads are synchronous local kernel I/O; cancellation is checked around
	// them and is not a guarantee of interrupting a blocked kernel read.
	raw, err := io.ReadAll(io.LimitReader(f, procPIDFDInfoLimit+1))
	after, ok := readProcPIDViewKey(root)
	return err == nil && ok && after == key && ctx.Err() == nil && exactProcPIDFDInfo(raw, wantPID, self)
}

func exactProcPIDFDInfo(raw []byte, wantPID int, self bool) bool {
	if wantPID <= 0 || len(raw) == 0 || len(raw) > procPIDFDInfoLimit || raw[len(raw)-1] != '\n' {
		return false
	}
	for _, c := range raw {
		if (c < 0x20 && c != '\t' && c != '\n') || c > 0x7e {
			return false
		}
	}
	var pid, levels bool
	want := strconv.Itoa(wantPID)
	for _, line := range strings.Split(string(raw[:len(raw)-1]), "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" {
			return false
		}
		if strings.EqualFold(name, "Pid") {
			if name != "Pid" || pid || strings.TrimSpace(value) != want {
				return false
			}
			pid = true
		}
		if strings.EqualFold(name, "NSpid") {
			parts := strings.Fields(value)
			if name != "NSpid" || levels || len(parts) == 0 || len(parts) > 32 ||
				parts[0] != want || (self && len(parts) != 1) {
				return false
			}
			for _, part := range parts {
				n, err := strconv.ParseUint(part, 10, 31)
				if err != nil || n == 0 || strconv.FormatUint(n, 10) != part {
					return false
				}
			}
			levels = true
		}
	}
	return pid && levels
}
