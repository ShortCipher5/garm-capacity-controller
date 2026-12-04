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

var (
	errBridgeDPKGWorkerCapture  = errors.New("dpkg worker snapshot unavailable")
	errBridgeDPKGWorkerMustExit = errors.New("dpkg worker ownership or cleanup uncertain; exit without retry")
)

// bridgeDPKGWorkerTerminal pins any uncertain os.File wrapper with the
// terminal result. The future supervisor must end the process without any
// further opens, resumption or retries. It may never use this as a recoverable
// per-attempt refusal.
type bridgeDPKGWorkerTerminal struct {
	cause    error
	retained [6]bridgeDPKGWorkerLockRef
}

func (e *bridgeDPKGWorkerTerminal) Error() string { return errBridgeDPKGWorkerMustExit.Error() }
func (e *bridgeDPKGWorkerTerminal) Unwrap() []error {
	return []error{errBridgeDPKGWorkerMustExit, e.cause}
}

// All descriptors are transferred in exact slot order by a future independently
// reviewed one-shot worker. This function never opens paths or proves host,
// admindir ancestry, native architecture, process containment or authority.
type bridgeDPKGWorkerCaptureSet struct {
	locks                     bridgeDPKGWorkerLockSet
	status, updates, unincorp bridgeDPKGWorkerLockRef
}

type bridgeDPKGWorkerCapture struct {
	statusSHA256 [sha256.Size]byte
	packageRow   bridgeDPKGStatusRow
}

// captureBridgeDPKGWorkerCandidate consumes the worker's six directly owned
// descriptors. The updates FD must be a fresh zero-offset reader, not an alias
// or shared cursor. Never create two owning os.File wrappers for a numeric
// FD. Missing/invalid or duplicate ownership and uncertain release or close
// are terminal: the worker must exit without further opens or retry.
// Locks never cross a successful call; success is diagnostic only.
func captureBridgeDPKGWorkerCandidate(ctx context.Context, set bridgeDPKGWorkerCaptureSet, nativeArch string) (bridgeDPKGWorkerCapture, error) {
	return captureBridgeDPKGWithClose(ctx, set, nativeArch, (*os.File).Close)
}

func captureBridgeDPKGWithClose(ctx context.Context, set bridgeDPKGWorkerCaptureSet, nativeArch string, closeFile func(*os.File) error) (result bridgeDPKGWorkerCapture, resultErr error) {
	refs := [...]bridgeDPKGWorkerLockRef{set.locks.frontend, set.locks.database, set.locks.triggers, set.status, set.updates, set.unincorp}
	// A duplicated numeric FD is quarantined, not closed even once here:
	// otherwise the other owning wrapper could later close a reused FD.
	type ownedFD struct {
		file *os.File
		fd   uintptr
	}
	var owned []ownedFD
	seenFD := make(map[uintptr]bool, len(refs)) // true means ambiguous
	bad := false
	defer func() {
		terminal := bad || errors.Is(resultErr, errBridgeDPKGRelease)
		for i := len(owned) - 1; i >= 0; i-- {
			if seenFD[owned[i].fd] {
				continue
			}
			if closeFile(owned[i].file) != nil {
				terminal = true
				resultErr = errors.Join(resultErr, errBridgeDPKGWorkerCapture)
			}
		}
		if ctx != nil && ctx.Err() != nil {
			resultErr = errors.Join(resultErr, errBridgeDPKGWorkerCapture)
		}
		if terminal {
			if resultErr == nil {
				resultErr = errBridgeDPKGWorkerCapture
			}
			resultErr = &bridgeDPKGWorkerTerminal{cause: resultErr, retained: refs}
		}
		if resultErr != nil {
			result = bridgeDPKGWorkerCapture{}
		}
	}()
	for _, ref := range refs {
		if ref.file == nil {
			bad = true
			continue
		}
		conn, err := ref.file.SyscallConn()
		if err != nil {
			bad = true
			continue
		}
		var fd uintptr
		if conn.Control(func(actual uintptr) { fd = actual }) != nil || fd < 3 || fd == ^uintptr(0) {
			bad = true
			continue
		}
		if _, exists := seenFD[fd]; exists {
			seenFD[fd] = true
			bad = true
			continue
		}
		seenFD[fd] = false
		owned = append(owned, ownedFD{file: ref.file, fd: fd})
	}
	if bad || ctx == nil || ctx.Err() != nil || !bridgeInputNativeArchitecture(nativeArch) {
		return result, errBridgeDPKGWorkerCapture
	}

	for i, ref := range refs {
		expected := ref.expected
		kind := uint32(unix.S_IFREG)
		if i == 4 {
			kind = unix.S_IFDIR
		}
		if expected.mode&unix.S_IFMT != kind || expected.dev != refs[0].expected.dev ||
			expected.uid != refs[0].expected.uid || expected.ino == 0 || expected.links < 1 ||
			(kind == unix.S_IFREG && expected.links != 1) {
			return result, errBridgeDPKGWorkerCapture
		}
		for _, earlier := range refs[:i] {
			if expected.ino == earlier.expected.ino {
				bad = true
				return result, errBridgeDPKGWorkerCapture
			}
		}
		wantAccess := unix.O_RDONLY
		if i < 3 {
			wantAccess = unix.O_RDWR
		}
		if !bridgeDPKGCaptureAccess(ref.file, wantAccess) {
			return result, errBridgeDPKGWorkerCapture
		}
	}

	err := withBridgeDPKGWorkerReadExclusion(ctx, set.locks, func(locked context.Context) error {
		current := func() bool {
			for _, ref := range refs[3:] {
				state, err := bridgeDPKGStat(ref.file)
				if err != nil || state != ref.expected || locked.Err() != nil {
					return false
				}
			}
			return true
		}
		if !current() {
			return errBridgeDPKGWorkerCapture
		}
		snapshot, err := readBridgeDPKGSnapshotCandidate(locked, set.status.file)
		if err != nil || !bridgeDPKGWorkerUpdatesEmpty(locked, set.updates.file) ||
			!bridgeDPKGWorkerUnincorpEmpty(locked, set.unincorp) {
			return errBridgeDPKGWorkerCapture
		}
		syntax, err := inspectBridgeDPKGTriggerCandidate(snapshot.raw, nativeArch, []byte{})
		if err != nil || !current() {
			return errBridgeDPKGWorkerCapture
		}
		result = bridgeDPKGWorkerCapture{statusSHA256: snapshot.digest, packageRow: syntax.packageRow}
		return nil
	})
	if err != nil {
		return bridgeDPKGWorkerCapture{}, err
	}
	return result, nil
}

func bridgeDPKGCaptureAccess(file *os.File, want int) bool {
	conn, err := file.SyscallConn()
	if err != nil {
		return false
	}
	var flags int
	var flagErr error
	err = conn.Control(func(fd uintptr) { flags, flagErr = unix.FcntlInt(fd, unix.F_GETFL, 0) })
	return err == nil && flagErr == nil && flags&unix.O_ACCMODE == want && flags&unix.O_PATH == 0
}

func bridgeDPKGWorkerUpdatesEmpty(ctx context.Context, file *os.File) bool {
	conn, err := file.SyscallConn()
	if err != nil {
		return false
	}
	var offset int64
	var seekErr error
	if err = conn.Control(func(fd uintptr) { offset, seekErr = unix.Seek(int(fd), 0, io.SeekCurrent) }); err != nil ||
		seekErr != nil || offset != 0 {
		return false
	}
	return confirmBridgeDPKGJournalEOF(ctx, func(buf []byte) (int, error) {
		var n int
		var readErr error
		if err := conn.Control(func(fd uintptr) { n, readErr = unix.Getdents(int(fd), buf) }); err != nil {
			return 0, err
		}
		return n, readErr
	}) == nil
}

func bridgeDPKGWorkerUnincorpEmpty(ctx context.Context, ref bridgeDPKGWorkerLockRef) bool {
	if ctx.Err() != nil || ref.expected.size != 0 {
		return false
	}
	var probe [1]byte
	n, err := ref.file.ReadAt(probe[:], 0)
	// Descriptor metadata including size and timestamps is checked again by
	// the caller before releasing the exclusion.
	return n == 0 && errors.Is(err, io.EOF) && ctx.Err() == nil
}
