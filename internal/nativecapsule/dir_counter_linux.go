//go:build linux

package nativecapsule

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

// OpenGuardedDirCounterGroup duplicates only the payload cgroup held from
// START. The original caller separately brackets its count with an authenticated
// running-instance read. It never selects a directory by PID or runner name.
func (g GuestKernel) OpenGuardedDirCounterGroup(ctx context.Context) (*os.File, error) {
	if ctx == nil || ctx.Err() != nil || g.state == nil {
		return nil, ErrCapsule
	}
	s := g.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.dirScope == nil || s.owner != nil || s.dirScope(ctx) != nil || !pidLive(s.pidfd) {
		return nil, ErrCapsule
	}
	key, ok := readCounterGroupKey(s.cgroup)
	if !ok || key.dev != s.cgroupDev || key.ino != s.cgroupIno {
		return nil, ErrCapsule
	}
	fd, err := unix.FcntlInt(uintptr(s.cgroup), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, ErrCapsule
	}
	return os.NewFile(uintptr(fd), "original-directory-runner-counters"), nil
}
