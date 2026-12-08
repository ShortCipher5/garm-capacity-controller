//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"unsafe"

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
	read  func([]byte) (int, error)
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
	cursorConn, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return bridgeDPKGJournalCursor{}, errBridgeDPKGJournalUnavailable
	}
	return bridgeDPKGJournalCursor{
		stat: func() (bridgeDPKGDescriptorState, error) { return bridgeDPKGStat(f) },
		read: func(buf []byte) (int, error) {
			var n int
			var readErr error
			if err := cursorConn.Control(func(fd uintptr) { n, readErr = unix.Getdents(int(fd), buf) }); err != nil {
				return 0, err
			}
			return n, readErr
		},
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
	if err := confirmBridgeDPKGJournalEOF(ctx, cursor.read); err != nil {
		return none, err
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

// Linux x/sys Getdents uses getdents64 on all supported architectures. Use
// the generated Linux Dirent field offsets and decode the native-endian
// record length without unsafe casts of unaligned or truncated memory.
const (
	bridgeDPKGDirReadBytes = 4096
	bridgeDPKGDirMaxReads  = 4
	bridgeDPKGDirName      = int(unsafe.Offsetof(unix.Dirent{}.Name))
	bridgeDPKGDirReclen    = int(unsafe.Offsetof(unix.Dirent{}.Reclen))
	bridgeDPKGDirAlign     = 8 // Linux filldir64 rounds records to sizeof(u64).
)

func confirmBridgeDPKGJournalEOF(ctx context.Context, read func([]byte) (int, error)) error {
	var buffer [bridgeDPKGDirReadBytes]byte
	var dots uint8
	for i := 0; i < bridgeDPKGDirMaxReads; i++ {
		if ctx.Err() != nil {
			return errBridgeDPKGJournalUnavailable
		}
		n, err := read(buffer[:])
		if err != nil || n < 0 || n > len(buffer) || ctx.Err() != nil {
			return errBridgeDPKGJournalUnavailable
		}
		// Only a successful kernel zero-byte result is EOF. Do not use
		// Go Readdirnames or ParseDirent: filtering can hide inode-zero
		// entries and cannot demonstrate this unfiltered boundary.
		if n == 0 {
			return nil
		}
		if err := inspectBridgeDPKGDirents(buffer[:n], &dots); err != nil {
			return err
		}
	}
	return errBridgeDPKGJournalUnavailable
}

func inspectBridgeDPKGDirents(raw []byte, dots *uint8) error {
	nonempty := false
	for len(raw) > 0 {
		if len(raw) < bridgeDPKGDirName+1 {
			return errBridgeDPKGJournalUnavailable
		}
		size := int(binary.NativeEndian.Uint16(raw[bridgeDPKGDirReclen : bridgeDPKGDirReclen+2]))
		if size < bridgeDPKGDirName+1 || size > len(raw) || size%bridgeDPKGDirAlign != 0 {
			return errBridgeDPKGJournalUnavailable
		}
		name, _, found := bytes.Cut(raw[bridgeDPKGDirName:size], []byte{0})
		exactSize := (bridgeDPKGDirName + len(name) + 1 + bridgeDPKGDirAlign - 1) &^ (bridgeDPKGDirAlign - 1)
		if !found || len(name) == 0 || len(name) > 255 || bytes.IndexByte(name, '/') >= 0 || exactSize != size {
			return errBridgeDPKGJournalUnavailable
		}
		var mark uint8
		switch string(name) {
		case ".":
			mark = 1
		case "..":
			mark = 2
		default:
			// Every other name blocks, including inode zero. The inode
			// is intentionally not consulted for this decision.
			nonempty = true
		}
		if *dots&mark != 0 {
			return errBridgeDPKGJournalUnavailable
		}
		*dots |= mark
		raw = raw[size:]
	}
	if nonempty {
		return errBridgeDPKGJournalNotEmpty
	}
	return nil
}
