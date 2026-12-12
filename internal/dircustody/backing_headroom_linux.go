package dircustody

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

// CoversBacking binds all independently commissioned routes on the host to
// the same onboarded storage directory and minimum free-space policy.
func (c OnboardingConfig) CoversBacking(spec AllocateSpec) bool {
	return c.Host != "" && c.Host == spec.Host && c.MinFreeBytes > 0 &&
		c.BackingDirectory != "" && c.BackingDirectory == spec.BackingDirectory
}

var errBackingHeadroom = errors.New("guarded backing space unavailable")

func backingFits(fs unix.Statfs_t, floor, need uint64) bool {
	if fs.Type != unix.EXT4_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY != 0 ||
		fs.Frsize <= 0 || fs.Bavail > math.MaxUint64/uint64(fs.Frsize) {
		return false
	}
	available := fs.Bavail * uint64(fs.Frsize)
	return available >= floor && available-floor >= need
}

// Wait briefly for a sibling without letting a stalled format tie up a
// platform request indefinitely. Closing the backing descriptor also drops
// this lock on abrupt exit.
func lockBacking(ctx context.Context, fd int) error {
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		if wait.Err() != nil {
			return unix.EBUSY
		}
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}
		select {
		case <-wait.Done():
			return unix.EBUSY
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// Only the physical allocation step needs the shared directory lock. Each
// lane retains its own reservation lock, intent, identity and recovery path.
// All participants (including the original fixed allocation path) take this
// lock before reading available space and hold it through materialization.
func prepareBacking(ctx context.Context, outerFD int, spec AllocateSpec, fsUUID string, fx allocEffects, floor uint64) (int, nativeidentity.DirMount, error) {
	var zero nativeidentity.DirMount
	if err := lockBacking(ctx, outerFD); err != nil {
		return -1, zero, err
	}
	defer unix.Flock(outerFD, unix.LOCK_UN)
	return prepareBackingLocked(ctx, outerFD, spec, fsUUID, fx, floor, false)
}

// Callers already hold the shared backing-directory lock. Idle preparations
// can only create an exclusive file, never adopt an unrecorded path.
func prepareBackingLocked(ctx context.Context, outerFD int, spec AllocateSpec, fsUUID string, fx allocEffects, floor uint64, exclusive bool) (int, nativeidentity.DirMount, error) {
	var zero nativeidentity.DirMount
	effect := fx.createFile
	need := spec.AllocatedBytes
	var st unix.Stat_t
	err := unix.Fstatat(outerFD, spec.BackingFileName, &st, unix.AT_SYMLINK_NOFOLLOW)
	switch {
	case err == nil:
		if exclusive || st.Mode&unix.S_IFMT != unix.S_IFREG {
			return -1, zero, errExists
		}
		effect = fx.adoptFile
		// A crash after formatting can leave a fully allocated image
		// without backing.json. This changes only the headroom calculation.
		// The adoption path must still prove the original size and UUID.
		if st.Size == int64(need) && st.Blocks >= int64(need/512) {
			need = 0
		}
	case !errors.Is(err, unix.ENOENT):
		return -1, zero, ErrHeld
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(outerFD, &fs) != nil || !backingFits(fs, floor, need) {
		return -1, zero, errBackingHeadroom
	}
	fd, mount, err := effect(ctx, outerFD, spec.BackingFileName, spec.AllocatedBytes, fsUUID, spec)
	if err != nil {
		return -1, zero, err
	}
	// Hold a partial result for the same operation if metadata, an
	// external writer or an incomplete allocation consumed the margin.
	if unix.Fstatfs(outerFD, &fs) != nil || !backingFits(fs, floor, 0) ||
		unix.Fstat(fd, &st) != nil || st.Blocks < int64(spec.AllocatedBytes/512) {
		_ = unix.Close(fd)
		return -1, zero, errBackingHeadroom
	}
	return fd, mount, nil
}
