//go:build linux

package nativecapsule

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

// QualifyHeldProcRoot verifies that an already-opened procfs directory
// descriptor exposes this owner process's own single-level numeric PID
// namespace view. It never falls back to ambient /proc or accepts a path.
func QualifyHeldProcRoot(ctx context.Context, root *os.File) error {
	if _, err := qualifyProcPIDView(ctx, root); err != nil {
		return ErrCapsule
	}
	return nil
}

// OpenQualifiedOwnerProcRoot opens the owner's local /proc directory descriptor
// with O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW and immediately qualifies it
// against this process's own pidfd and single-level NSpid view. On any
// qualification failure (e.g. hidepid, non-procfs mount, or ancestor PID view),
// it closes the descriptor and fails closed with ErrCapsule.
func OpenQualifiedOwnerProcRoot(ctx context.Context) (*os.File, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrCapsule
	}
	fd, err := unix.Open("/proc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrCapsule
	}
	root := os.NewFile(uintptr(fd), "owner-proc-root")
	if err := QualifyHeldProcRoot(ctx, root); err != nil {
		_ = root.Close()
		return nil, ErrCapsule
	}
	return root, nil
}
