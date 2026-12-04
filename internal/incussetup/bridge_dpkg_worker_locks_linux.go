//go:build linux

package incussetup

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const bridgeDPKGReadLockWait = 2 * time.Second

var (
	errBridgeDPKGReadExclusion = errors.New("dpkg read exclusion unavailable")
	errBridgeDPKGRelease       = errors.New("dpkg worker lock release failed; worker must exit")
)

// These descriptors must be owned solely by a one-shot worker process. The
// worker supervisor must establish their exact same-admindir ancestry and
// reviewed roles before entry. This primitive checks the retained identities,
// not their paths, environment, privilege, or the supervisor's authority.
type bridgeDPKGWorkerLockRef struct {
	file     *os.File
	expected bridgeDPKGDescriptorState
}

type bridgeDPKGWorkerLockSet struct {
	frontend, database, triggers bridgeDPKGWorkerLockRef
}

// withBridgeDPKGWorkerReadExclusion is a worker-only syscall primitive, not a
// gateway API. POSIX record locks are process-owned: closing an alias for any
// locked inode in the process can drop the lock. Neither a caller's boolean
// nor the shape of an FD can establish exclusive worker ownership. The outer
// supervisor must serialize the dedicated process, prevent aliased closes,
// and stop it on release failure or loss of its external bound.
//
// The synchronous callback may do bounded read-only inspection only. It
// receives no descriptors or ownership grant and must not start dpkg, APT,
// a child, or another asynchronous operation. This helper never closes the
// worker's files. It cannot interrupt a blocked filesystem call or callback.
// Releasing these locks does not hand authority to a later package operation.
func withBridgeDPKGWorkerReadExclusion(ctx context.Context, set bridgeDPKGWorkerLockSet, read func(context.Context) error) error {
	refs := [3]bridgeDPKGWorkerLockRef{set.frontend, set.database, set.triggers}
	var slots [3]bridgeDPKGReadLockSlot
	for i, ref := range refs {
		if ref.file == nil {
			return errBridgeDPKGReadExclusion
		}
		file := ref.file
		slots[i] = bridgeDPKGReadLockSlot{
			expected: ref.expected,
			stat:     func() (bridgeDPKGDescriptorState, error) { return bridgeDPKGStat(file) },
			apply:    func(lock bool) error { return setBridgeDPKGWorkerLock(file, lock) },
		}
	}
	return readUnderBridgeDPKGWorkerLocks(ctx, slots, read)
}

func setBridgeDPKGWorkerLock(f *os.File, acquire bool) error {
	conn, err := f.SyscallConn()
	if err != nil {
		return errBridgeDPKGReadExclusion
	}
	kind := int16(unix.F_UNLCK)
	if acquire {
		kind = unix.F_WRLCK
	}
	lock := unix.Flock_t{Type: kind, Whence: int16(unix.SEEK_SET), Start: 0, Len: 0}
	var callErr error
	if err := conn.Control(func(fd uintptr) {
		callErr = unix.FcntlFlock(fd, unix.F_SETLK, &lock)
	}); err != nil || callErr != nil {
		return errBridgeDPKGReadExclusion
	}
	return nil
}

type bridgeDPKGReadLockSlot struct {
	expected bridgeDPKGDescriptorState
	stat     func() (bridgeDPKGDescriptorState, error)
	apply    func(acquire bool) error
}

func readUnderBridgeDPKGWorkerLocks(ctx context.Context, slots [3]bridgeDPKGReadLockSlot, read func(context.Context) error) (result error) {
	if ctx == nil || ctx.Err() != nil || read == nil {
		return errBridgeDPKGReadExclusion
	}
	ctx, cancel := context.WithTimeout(ctx, bridgeDPKGReadLockWait)
	defer cancel()
	for i, slot := range slots {
		p := slot.expected
		if p.mode&unix.S_IFMT != unix.S_IFREG || p.links != 1 || p.ino == 0 ||
			p.dev != slots[0].expected.dev || p.uid != slots[0].expected.uid || slot.stat == nil || slot.apply == nil {
			return errBridgeDPKGReadExclusion
		}
		for j := 0; j < i; j++ {
			if p.ino == slots[j].expected.ino {
				return errBridgeDPKGReadExclusion
			}
		}
	}
	held := 0
	defer func() {
		for i := held - 1; i >= 0; i-- {
			// Cancellation cannot suppress unlock, and one release failure
			// must not skip the other slots.
			if err := slots[i].apply(false); err != nil {
				result = errors.Join(result, errBridgeDPKGRelease)
			}
		}
		// A canceled scope cannot escape as success even if the read and
		// identity checks passed just before reverse release started.
		if result == nil && ctx.Err() != nil {
			result = errBridgeDPKGReadExclusion
		}
	}()
	current := func(slot bridgeDPKGReadLockSlot) bool {
		if ctx.Err() != nil {
			return false
		}
		actual, err := slot.stat()
		return err == nil && actual == slot.expected && ctx.Err() == nil
	}
	for _, slot := range slots {
		if !current(slot) || slot.apply(true) != nil {
			return errBridgeDPKGReadExclusion
		}
		held++
	}
	for _, slot := range slots {
		if !current(slot) {
			return errBridgeDPKGReadExclusion
		}
	}
	if err := read(ctx); err != nil {
		return err
	}
	for _, slot := range slots {
		if !current(slot) {
			return errBridgeDPKGReadExclusion
		}
	}
	return nil
}
