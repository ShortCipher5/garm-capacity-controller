//go:build linux

package incussetup

import (
	"context"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

var (
	errBridgeDPKGJournalUnavailable = errors.New("dpkg updates directory observation unavailable")
	errBridgeDPKGJournalNotEmpty    = errors.New("dpkg updates directory contains an entry")
)

// bridgeDPKGJournalCandidate describes a complete empty enumeration of one
// reviewed-by-caller directory descriptor, not a clean dpkg database or a
// lock guarantee. Only an independently owned read scope can bind the real
// admindir, status, updates, both lock inodes and host identity.
type bridgeDPKGJournalCandidate struct {
	observed bridgeDPKGDescriptorState
}

// readBridgeDPKGJournalCandidate does not acquire any package lock or resolve
// an external path. The caller retains the original descriptor and must not
// close it during inspection. The private "." open creates a fresh directory
// cursor rather than reusing a potentially exhausted caller cursor.
func readBridgeDPKGJournalCandidate(ctx context.Context, dir *os.File) (bridgeDPKGJournalCandidate, error) {
	if ctx == nil || ctx.Err() != nil || dir == nil {
		return bridgeDPKGJournalCandidate{}, errBridgeDPKGJournalUnavailable
	}
	return readBridgeDPKGJournalDirectory(ctx, func() (bridgeDPKGDescriptorState, error) {
		return bridgeDPKGStat(dir)
	}, func() (bridgeDPKGJournalCursor, error) {
		return openBridgeDPKGJournalCursor(dir)
	})
}

type bridgeDPKGJournalCursor struct {
	stat  func() (bridgeDPKGDescriptorState, error)
	read  func() ([]string, error)
	close func()
}

func openBridgeDPKGJournalCursor(dir *os.File) (bridgeDPKGJournalCursor, error) {
	conn, err := dir.SyscallConn()
	if err != nil {
		return bridgeDPKGJournalCursor{}, errBridgeDPKGJournalUnavailable
	}
	fd := -1
	var openErr error
	if err := conn.Control(func(original uintptr) {
		fd, openErr = unix.Openat(int(original), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	}); err != nil || openErr != nil || fd < 0 {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return bridgeDPKGJournalCursor{}, errBridgeDPKGJournalUnavailable
	}
	f := os.NewFile(uintptr(fd), "dpkg-updates-cursor")
	if f == nil {
		_ = unix.Close(fd)
		return bridgeDPKGJournalCursor{}, errBridgeDPKGJournalUnavailable
	}
	return bridgeDPKGJournalCursor{
		stat:  func() (bridgeDPKGDescriptorState, error) { return bridgeDPKGStat(f) },
		read:  func() ([]string, error) { return f.Readdirnames(1) },
		close: func() { _ = f.Close() },
	}, nil
}

func readBridgeDPKGJournalDirectory(ctx context.Context, stat func() (bridgeDPKGDescriptorState, error), open func() (bridgeDPKGJournalCursor, error)) (bridgeDPKGJournalCandidate, error) {
	var none bridgeDPKGJournalCandidate
	if ctx == nil || ctx.Err() != nil {
		return none, errBridgeDPKGJournalUnavailable
	}
	before, err := stat()
	if err != nil || ctx.Err() != nil || before.mode&unix.S_IFMT != unix.S_IFDIR || before.links < 1 || before.ino == 0 {
		return none, errBridgeDPKGJournalUnavailable
	}
	cursor, err := open()
	if err != nil {
		return none, errBridgeDPKGJournalUnavailable
	}
	defer cursor.close()
	first, err := cursor.stat()
	if err != nil || first != before || ctx.Err() != nil {
		return none, errBridgeDPKGJournalUnavailable
	}
	names, err := cursor.read()
	if ctx.Err() != nil || (err != nil && !errors.Is(err, io.EOF)) {
		return none, errBridgeDPKGJournalUnavailable
	}
	if len(names) != 0 {
		// Numbered records and any unexpected/temp entries block. No
		// caller-visible name, repair, or assertion of package status.
		return none, errBridgeDPKGJournalNotEmpty
	}
	if !errors.Is(err, io.EOF) {
		return none, errBridgeDPKGJournalUnavailable
	}
	last, err := cursor.stat()
	if err != nil || last != before || ctx.Err() != nil {
		return none, errBridgeDPKGJournalUnavailable
	}
	after, err := stat()
	if err != nil || after != before || ctx.Err() != nil {
		return none, errBridgeDPKGJournalUnavailable
	}
	return bridgeDPKGJournalCandidate{observed: before}, nil
}
