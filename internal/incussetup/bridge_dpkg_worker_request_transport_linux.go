//go:build linux

package incussetup

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

const bridgeDPKGWorkerRequestSeals = unix.F_SEAL_EXEC | unix.F_SEAL_WRITE |
	unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL

var (
	errBridgeDPKGWorkerRequestTransport = errors.New("dpkg diagnostic sealed request unavailable")
	errBridgeDPKGWorkerRequestKernel    = errors.New("dpkg diagnostic non-executable memfd unavailable")
)

// Copies share a single owned reader. There is no caller-selected destination,
// worker launch, or authority assertion here. A future trusted launcher must
// transfer the sole returned handle to its exact direct child and close its
// own copy; the receiver must independently establish that handoff.
type bridgeDPKGWorkerRequestTransport struct {
	state *bridgeDPKGWorkerRequestTransportState
}

type bridgeDPKGWorkerRequestTransportState struct {
	mu     sync.Mutex
	reader *os.File
}

func stageBridgeDPKGWorkerRequest(raw []byte, expected bridgeDPKGWorkerRequestExpected) (bridgeDPKGWorkerRequestTransport, error) {
	var none bridgeDPKGWorkerRequestTransport
	if len(raw) == 0 || len(raw) > bridgeDPKGWorkerRequestMax {
		return none, errBridgeDPKGWorkerRequestTransport
	}
	// Own exactly the bytes matched, not a caller buffer that can be
	// changed after validation. Ordinary Go non-racing slice rules apply.
	data := bytes.Clone(raw)
	if _, err := matchBridgeDPKGWorkerRequest(data, expected); err != nil {
		return none, errBridgeDPKGWorkerRequestTransport
	}
	// Mirrors the existing protected-guest SQV writer->seals->O_RDONLY
	// reopen pattern, with non-executable sealing required for this data.
	writer, err := unix.MemfdCreate("garm-dpkg-request", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
			return none, errBridgeDPKGWorkerRequestKernel
		}
		return none, errBridgeDPKGWorkerRequestTransport
	}
	defer func() {
		if writer >= 0 {
			_ = unix.Close(writer)
		}
	}()
	for remaining := data; len(remaining) > 0; {
		n, writeErr := unix.Write(writer, remaining)
		if writeErr != nil || n <= 0 || n > len(remaining) {
			return none, errBridgeDPKGWorkerRequestTransport
		}
		remaining = remaining[n:]
	}
	if _, err := unix.FcntlInt(uintptr(writer), unix.F_ADD_SEALS, bridgeDPKGWorkerRequestSeals); err != nil {
		return none, errBridgeDPKGWorkerRequestTransport
	}
	var source unix.Stat_t
	if unix.Fstat(writer, &source) != nil {
		return none, errBridgeDPKGWorkerRequestTransport
	}
	// The only opened path is this process's held memfd via procfs. No
	// package or caller path is opened and there is no weaker fallback.
	reader, err := unix.Open("/proc/self/fd/"+strconv.Itoa(writer), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return none, errBridgeDPKGWorkerRequestTransport
	}
	defer func() {
		if reader >= 0 {
			_ = unix.Close(reader)
		}
	}()
	actual, err := inspectBridgeDPKGWorkerRequestDescriptor(reader)
	flags, flagErr := unix.FcntlInt(uintptr(reader), unix.F_GETFD, 0)
	offset, offsetErr := unix.Seek(reader, 0, unix.SEEK_CUR)
	if err != nil || flagErr != nil || flags&unix.FD_CLOEXEC == 0 || offsetErr != nil || offset != 0 ||
		source.Dev != actual.Dev || source.Ino != actual.Ino || actual.Size != int64(len(data)) {
		return none, errBridgeDPKGWorkerRequestTransport
	}
	closeErr := unix.Close(writer)
	writer = -1 // never close/reuse the same numeric descriptor after Close
	if closeErr != nil {
		return none, errBridgeDPKGWorkerRequestTransport
	}
	file := os.NewFile(uintptr(reader), "garm-dpkg-request")
	if file == nil {
		return none, errBridgeDPKGWorkerRequestTransport
	}
	reader = -1
	return bridgeDPKGWorkerRequestTransport{state: &bridgeDPKGWorkerRequestTransportState{reader: file}}, nil
}

func inspectBridgeDPKGWorkerRequestDescriptor(fd int) (unix.Stat_t, error) {
	var info unix.Stat_t
	var fs unix.Statfs_t
	if fd < 3 || unix.Fstat(fd, &info) != nil || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.TMPFS_MAGIC ||
		info.Mode&unix.S_IFMT != unix.S_IFREG || info.Mode&0111 != 0 || info.Nlink != 0 ||
		info.Size < 1 || info.Size > bridgeDPKGWorkerRequestMax {
		return unix.Stat_t{}, errBridgeDPKGWorkerRequestTransport
	}
	status, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	seals, sealErr := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
	if err != nil || status&(unix.O_ACCMODE|unix.O_PATH) != unix.O_RDONLY ||
		sealErr != nil || seals != bridgeDPKGWorkerRequestSeals {
		return unix.Stat_t{}, errBridgeDPKGWorkerRequestTransport
	}
	return info, nil
}

func (t bridgeDPKGWorkerRequestTransport) detach() *os.File {
	if t.state == nil {
		return nil
	}
	t.state.mu.Lock()
	defer t.state.mu.Unlock()
	f := t.state.reader
	t.state.reader = nil
	return f
}

// take transfers ownership exactly once, even if the transport was copied.
func (t bridgeDPKGWorkerRequestTransport) take() (*os.File, error) {
	f := t.detach()
	if f == nil {
		return nil, errBridgeDPKGWorkerRequestTransport
	}
	return f, nil
}

// close discards a still-owned reader; it does not close another owner's file.
func (t bridgeDPKGWorkerRequestTransport) close() error {
	f := t.detach()
	if f != nil && f.Close() != nil {
		return errBridgeDPKGWorkerRequestTransport
	}
	return nil
}

// consume borrows no ambient path and consumes the caller's exact owned
// file, even on refusal. Seals preserve byte integrity, not peer, launch,
// descriptors, or package authority. The read end and expected evidence
// must independently be established by the future receiver's launch scope.
func consumeBridgeDPKGWorkerRequest(file *os.File, expected bridgeDPKGWorkerRequestExpected) (out bridgeDPKGWorkerRequestExpected, resultErr error) {
	if file == nil {
		return out, errBridgeDPKGWorkerRequestTransport
	}
	defer func() {
		if file.Close() != nil {
			out, resultErr = bridgeDPKGWorkerRequestExpected{}, errBridgeDPKGWorkerRequestTransport
		}
	}()
	conn, err := file.SyscallConn()
	if err != nil {
		return out, errBridgeDPKGWorkerRequestTransport
	}
	var info unix.Stat_t
	var inspectErr error
	if conn.Control(func(fd uintptr) { info, inspectErr = inspectBridgeDPKGWorkerRequestDescriptor(int(fd)) }) != nil || inspectErr != nil {
		return out, errBridgeDPKGWorkerRequestTransport
	}
	// Size and content cannot change after the exact seals are established.
	// ReadAt avoids accepting a peer-controlled, mutable cursor.
	raw := make([]byte, int(info.Size))
	if n, err := file.ReadAt(raw, 0); err != nil || n != len(raw) {
		return out, errBridgeDPKGWorkerRequestTransport
	}
	return matchBridgeDPKGWorkerRequest(raw, expected)
}
