//go:build linux

package incussetup

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const bridgeDPKGReadChunk = 64 << 10

var errBridgeDPKGSnapshot = errors.New("dpkg status descriptor snapshot unavailable")

// A completed descriptor read remains an unqualified candidate. Neither these
// bytes nor their digest prove they came from the current native status path,
// that dpkg is excluded, or that there are no queued updates.
type bridgeDPKGSnapshotCandidate struct {
	raw    []byte
	digest [sha256.Size]byte
}

type bridgeDPKGDescriptorState struct {
	dev, ino, links uint64
	mode, uid, gid  uint32
	size            int64
	mtime, ctime    unix.Timespec
}

func bridgeDPKGStat(f *os.File) (bridgeDPKGDescriptorState, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return bridgeDPKGDescriptorState{}, errBridgeDPKGSnapshot
	}
	var s unix.Stat_t
	var statErr error
	if err := raw.Control(func(fd uintptr) { statErr = unix.Fstat(int(fd), &s) }); err != nil || statErr != nil {
		return bridgeDPKGDescriptorState{}, errBridgeDPKGSnapshot
	}
	return bridgeDPKGDescriptorState{
		dev: uint64(s.Dev), ino: uint64(s.Ino), links: uint64(s.Nlink), mode: uint32(s.Mode),
		uid: s.Uid, gid: s.Gid, size: s.Size, mtime: s.Mtim, ctime: s.Ctim,
	}, nil
}

// readBridgeDPKGSnapshotCandidate does not open or resolve a path and does not
// change the descriptor's position or lifetime. A future owner must open the
// expected regular file from a trusted directory without following symlinks,
// pin that path to this descriptor and hold dpkg's mutation exclusion through
// read and classification, with pending updates and host/arch checked within
// that scope. None of those facts may be asserted by a boolean here.
// Cancellation is checked between operations; it cannot interrupt a kernel
// filesystem read that is already blocked.
func readBridgeDPKGSnapshotCandidate(ctx context.Context, f *os.File) (bridgeDPKGSnapshotCandidate, error) {
	if f == nil {
		return bridgeDPKGSnapshotCandidate{}, errBridgeDPKGSnapshot
	}
	return readBridgeDPKGDescriptor(ctx, func() (bridgeDPKGDescriptorState, error) {
		return bridgeDPKGStat(f)
	}, f.ReadAt)
}

func readBridgeDPKGDescriptor(ctx context.Context, stat func() (bridgeDPKGDescriptorState, error), readAt func([]byte, int64) (int, error)) (bridgeDPKGSnapshotCandidate, error) {
	var empty bridgeDPKGSnapshotCandidate
	if ctx == nil || ctx.Err() != nil {
		return empty, errBridgeDPKGSnapshot
	}
	before, err := stat()
	if err != nil || ctx.Err() != nil || before.mode&unix.S_IFMT != unix.S_IFREG ||
		before.links != 1 || before.ino == 0 || before.size < 1 || before.size > maxBridgeDPKGStatusBytes {
		return empty, errBridgeDPKGSnapshot
	}
	data := make([]byte, int(before.size))
	for off := 0; off < len(data); {
		if ctx.Err() != nil {
			return empty, errBridgeDPKGSnapshot
		}
		end := min(off+bridgeDPKGReadChunk, len(data))
		if n, err := readAt(data[off:end], int64(off)); n != end-off || err != nil {
			return empty, errBridgeDPKGSnapshot
		}
		off = end
	}
	var probe [1]byte
	if ctx.Err() != nil {
		return empty, errBridgeDPKGSnapshot
	}
	if n, err := readAt(probe[:], before.size); n != 0 || !errors.Is(err, io.EOF) || ctx.Err() != nil {
		return empty, errBridgeDPKGSnapshot
	}
	after, err := stat()
	if err != nil || ctx.Err() != nil || after != before {
		return empty, errBridgeDPKGSnapshot
	}
	sum := sha256.Sum256(data)
	if ctx.Err() != nil {
		return empty, errBridgeDPKGSnapshot
	}
	return bridgeDPKGSnapshotCandidate{raw: data, digest: sum}, nil
}
