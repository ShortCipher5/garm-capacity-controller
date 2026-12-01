//go:build linux

package nativecapsule

import (
	"context"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// provisioningBirthAnchor is a fresh, process-local directory lifetime. Copies
// share a single close and failure state. It is not used by current constructors
// and its presence cannot authorize any provisioning, allocation or deployment.
type provisioningBirthAnchor struct {
	state *provisioningBirthAnchorState
}

type provisioningBirthAnchorState struct {
	mu                  sync.Mutex
	root, parent, birth *os.File
	rootID, parentID    provisioningIdentity
	birthID             provisioningIdentity
	name, approvedPlan  string
	uid, gid            uint32
	failed              bool
	attempt, complete   openedProvisioningStamp
}

// createProvisioningBirthAnchor is a private constructor preview. The caller
// must already possess the original protected artifact root and its held state
// subdirectory. No pathname or late reopen is a substitute for either.
func createProvisioningBirthAnchor(ctx context.Context, root, heldState *os.File, birth string) (provisioningBirthAnchor, error) {
	return createOwnedProvisioningBirthAnchor(ctx, root, heldState, birth, 0, 0)
}

func createOwnedProvisioningBirthAnchor(ctx context.Context, root, heldState *os.File, birth string, uid, gid uint32) (provisioningBirthAnchor, error) {
	var none provisioningBirthAnchor
	if ctx == nil || ctx.Err() != nil || root == nil || heldState == nil || !hash(birth) ||
		birth == "0000000000000000000000000000000000000000000000000000000000000000" {
		return none, ErrCapsule
	}
	s := &provisioningBirthAnchorState{name: birth, uid: uid, gid: gid}
	keep := false
	defer func() {
		if !keep {
			s.closeLocked()
		}
	}()
	var err error
	s.root, err = ownedProvisioningFile(root, "artifact-root")
	if err != nil {
		return none, ErrCapsule
	}
	held, err := ownedProvisioningFile(heldState, "held-state")
	if err != nil {
		return none, ErrCapsule
	}
	defer held.Close()
	var ok bool
	s.rootID, ok = readProvisioningIdentity(int(s.root.Fd()), uid, gid, unix.S_IFDIR, 0700)
	if !ok {
		return none, ErrCapsule
	}
	s.parentID, ok = readProvisioningIdentity(int(held.Fd()), uid, gid, unix.S_IFDIR, 0700)
	if !ok || s.rootID.mount != s.parentID.mount || s.rootID.st.Dev != s.parentID.st.Dev || sameProvisioningNode(s.rootID, s.parentID) {
		return none, ErrCapsule
	}
	s.parent, err = openOwnedProvisioningDir(int(s.root.Fd()), "state")
	if err != nil || !s.stateAttached() || ctx.Err() != nil {
		return none, ErrCapsule
	}
	parent := int(s.parent.Fd())
	if unix.Mkdirat(parent, birth, 0700) != nil {
		return none, ErrCapsule // EEXIST is never a recovery or adoption path.
	}
	// Once created, a denied/uncertain attempt leaves the directory in place.
	// The trusted artifact owner must exclude other state writers independently.
	var created unix.Stat_t
	if unix.Fstatat(parent, birth, &created, unix.AT_SYMLINK_NOFOLLOW) != nil || ctx.Err() != nil {
		return none, ErrCapsule
	}
	s.birth, err = openOwnedProvisioningDir(parent, birth)
	if err != nil {
		return none, ErrCapsule
	}
	s.birthID, ok = readProvisioningIdentity(int(s.birth.Fd()), uid, gid, unix.S_IFDIR, 0700)
	if !ok || s.birthID.mount != s.parentID.mount || s.birthID.st.Dev != created.Dev || s.birthID.st.Ino != created.Ino ||
		s.birthID.st.Ctim != created.Ctim || s.birthID.st.Mtim != created.Mtim ||
		s.birth.Sync() != nil || s.parent.Sync() != nil || !s.birthAttached() || ctx.Err() != nil {
		return none, ErrCapsule
	}
	keep = true
	return provisioningBirthAnchor{state: s}, nil
}

// pinApprovedPlan is done once in the original owner before it writes either
// provisioning stamp. expectedPlan comes from the independently approved
// canonical plan, not from a later inspection of the directory.
func (a provisioningBirthAnchor) pinApprovedPlan(ctx context.Context, expectedPlan string) error {
	s := a.state
	if s == nil || ctx == nil || ctx.Err() != nil || !hash(expectedPlan) ||
		expectedPlan == "0000000000000000000000000000000000000000000000000000000000000000" {
		return ErrCapsule
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.approvedPlan != "" {
		return ErrCapsule
	}
	if !s.birthAttached() {
		s.closeLocked()
		return ErrCapsule
	}
	for _, name := range []string{"provision-attempt.json", "provision-complete.json"} {
		var st unix.Stat_t
		if unix.Fstatat(int(s.birth.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			s.closeLocked()
			return ErrCapsule
		}
	}
	if !s.birthAttached() || ctx.Err() != nil {
		s.closeLocked()
		return ErrCapsule
	}
	s.approvedPlan = expectedPlan
	return nil
}

// verify checks only the private original stamps as a synchronous observation.
// It is not a substitute for live owner, native, or continuous authority.
func (a provisioningBirthAnchor) verify(ctx context.Context) error {
	s := a.state
	if s == nil || ctx == nil || ctx.Err() != nil {
		return ErrCapsule
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.approvedPlan == "" {
		return ErrCapsule
	}
	if !s.birthAttached() || readAnchoredProvisioning(ctx, s.parent, s.birth, s.name, s.approvedPlan, s.uid, s.gid) != nil ||
		!s.birthAttached() || ctx.Err() != nil {
		s.closeLocked()
		return ErrCapsule
	}
	return nil
}

func (a provisioningBirthAnchor) Close() {
	if s := a.state; s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.closeLocked()
	}
}

func (s *provisioningBirthAnchorState) closeLocked() {
	s.failed = true
	for _, f := range []*os.File{s.attempt.file, s.complete.file, s.birth, s.parent, s.root} {
		if f != nil {
			_ = f.Close()
		}
	}
	s.birth, s.parent, s.root = nil, nil, nil
	s.attempt, s.complete = openedProvisioningStamp{}, openedProvisioningStamp{}
}

func (s *provisioningBirthAnchorState) stateAttached() bool {
	return s.root != nil && s.parent != nil &&
		s.directoryMatches(s.root, s.rootID) && s.directoryMatches(s.parent, s.parentID) &&
		s.verifyChildDirectory(s.root, "state", s.parentID)
}

func (s *provisioningBirthAnchorState) birthAttached() bool {
	return s.birth != nil && s.stateAttached() && s.directoryMatches(s.birth, s.birthID) &&
		s.verifyChildDirectory(s.parent, s.name, s.birthID)
}

func (s *provisioningBirthAnchorState) directoryMatches(f *os.File, want provisioningIdentity) bool {
	got, ok := readProvisioningIdentity(int(f.Fd()), s.uid, s.gid, unix.S_IFDIR, 0700)
	return ok && sameProvisioningNode(got, want)
}

func (s *provisioningBirthAnchorState) verifyChildDirectory(parent *os.File, name string, want provisioningIdentity) bool {
	fd, err := openProvisioningAt(int(parent.Fd()), name, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	got, ok := readProvisioningIdentity(fd, s.uid, s.gid, unix.S_IFDIR, 0700)
	return ok && sameProvisioningNode(got, want)
}

func ownedProvisioningFile(f *os.File, name string) (*os.File, error) {
	fd, err := dupProvisioningDescriptor(f)
	if err != nil {
		return nil, err
	}
	return nameProvisioningFile(fd, name)
}

func openOwnedProvisioningDir(parent int, name string) (*os.File, error) {
	fd, err := openProvisioningAt(parent, name, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	return nameProvisioningFile(fd, name)
}

func nameProvisioningFile(fd int, name string) (*os.File, error) {
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		unix.Close(fd)
		return nil, ErrCapsule
	}
	return f, nil
}
