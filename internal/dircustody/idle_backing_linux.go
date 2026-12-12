//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"golang.org/x/sys/unix"
)

// These records live alongside, never inside, the native generation. A
// withdrawn preparation does not spend a lane epoch. The stable lane lock
// excludes ordinary birth, competing preparations and retirement throughout.
type idleIntent struct {
	Operation, Scope, Request, Kernel, Boot, UUID string
	Epoch, Namespace, Size                        uint64
	Directory                                     nativeidentity.DirMount
	StartedAt                                     time.Time
}
type idleReady struct {
	Intent idleIntent
	File   nativeidentity.DirMount
}

func (r idleReady) digest() string { return commitment("garm-dir-idle-ready/v1", r) }

type idleSpent struct {
	Operation, Scope, Request, Boot, Backing string
	Directory, File                          nativeidentity.DirMount
}

func (s idleSpent) digest() string { return commitment("garm-dir-idle-withdrawn/v1", s) }

type idleAction uint8

const (
	idlePrepare idleAction = iota
	idleRecover
	idleWithdraw
	idleTransfer
	idleCancel
)

type idleEffects struct {
	allocEffects
	references func(nativeidentity.DirMount, int) error
}

func productionIdleEffects() idleEffects {
	return idleEffects{productionAllocEffects(), remotedisktelemetry.VerifyUnusedBackingReferences}
}

// PrepareIdleBacking requires an already charged preparation and the caller's
// current commissioning checks. No native key, loop, mount or runner is born.
func PrepareIdleBacking(ctx context.Context, in HostGenerationSpec, preparationID string) (string, error) {
	return runIdle(ctx, in, preparationID, "", idlePrepare, productionIdleEffects())
}

// RecoverIdleBacking revalidates a completed preparation without creating,
// adopting or repairing any image or journal entry.
func RecoverIdleBacking(ctx context.Context, in HostGenerationSpec, preparationID string) (string, error) {
	return runIdle(ctx, in, preparationID, "", idleRecover, productionIdleEffects())
}

// WithdrawIdleBacking returns only a committed independent custody receipt.
// Empty backingDigest seals a never-started operation. It cannot dispose of
// an attempted operation, even when the filesystem path has disappeared.
func WithdrawIdleBacking(ctx context.Context, in HostGenerationSpec, preparationID, backingDigest string) (string, error) {
	return runIdle(ctx, in, preparationID, backingDigest, idleWithdraw, productionIdleEffects())
}

// CancelIdleBacking seals an unacknowledged preparation under the same
// locks as formatting. If preparation won the race, only its complete,
// independently revalidated journal can supply the missing digest.
func CancelIdleBacking(ctx context.Context, in HostGenerationSpec, id string) (string, error) {
	return runIdle(ctx, in, id, "", idleCancel, productionIdleEffects())
}

func runIdle(ctx context.Context, in HostGenerationSpec, id, digest string, action idleAction, fx idleEffects) (string, error) {
	if !validGenerationInput(ctx, in) || !validHash(id) {
		return "", ErrHeld
	}
	parent, err := lockDirectory(in.StateDirectory)
	if err != nil {
		return "", err
	}
	defer parent.Close()
	result, _, err := idleLocked(ctx, parent, in, id, digest, action, fx)
	return result, err
}

func idleActive(request string) string { return "idle-owner-" + request + ".json" }
func idleAbsent(dir *os.File, name string) bool {
	var st unix.Stat_t
	return errors.Is(unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT)
}
func exactIdleRecord(dir *os.File, name string, v any) bool {
	raw, err := readRecord(dir, name)
	return err == nil && bytes.Equal(raw, canonical(v))
}

func idleScope(in HostGenerationSpec) string {
	// The pinned server key in Storage binds the native material; no secret
	// bytes enter a preparation journal, receipt, or public commitment.
	in.BaseCertificate, in.BaseKey = nil, nil
	return commitment("garm-dir-idle-scope/v1", in)
}

func validIdleUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' || s[14] != '4' || !strings.ContainsRune("89ab", rune(s[19])) {
		return false
	}
	_, err := hex.DecodeString(compactAllocUUID(s))
	return err == nil && strings.ToLower(s) == s
}

func loadIdleReady(parent *os.File, ready, intent string, want idleIntent) (idleReady, error) {
	var r idleReady
	raw, err := readRecord(parent, ready)
	if err != nil || json.Unmarshal(raw, &r) != nil || !bytes.Equal(raw, canonical(r)) || !validIdleUUID(r.Intent.UUID) || r.Intent.StartedAt.IsZero() || !r.File.Valid() {
		return idleReady{}, ErrHeld
	}
	want.UUID, want.StartedAt = r.Intent.UUID, r.Intent.StartedAt
	if want != r.Intent || !exactIdleRecord(parent, intent, want) || parent.Sync() != nil {
		return idleReady{}, ErrHeld
	}
	return r, nil
}

func idleLocked(ctx context.Context, parent *os.File, in HostGenerationSpec, id, digest string, action idleAction, fx idleEffects) (string, *idleReady, error) {
	spec := in.Storage
	policy, err := nativeapi.NewGuardedDirPolicy(in.Policy)
	if err != nil || in.Platform.Boundary != PlatformBoundaryName || in.Platform.RequireLiveDaemonInGrp ||
		in.Platform.DaemonDevicePin.CgroupPath == "" || in.Platform.LoopReservationDir == spec.LoopReservationDir ||
		policy.Host() != spec.Host || policy.Controller() != spec.Controller || policy.Digest() != spec.PolicyDigest ||
		!validHash(id) || in.Epoch == 0 || (in.Epoch == 1 && in.PreviousSHA256 != "") || (in.Epoch > 1 && !validHash(in.PreviousSHA256)) ||
		(digest != "" && !validHash(digest)) || verifyPinnedExecutable(spec.MKFSPath, spec.MKFSSHA256) != nil || ctx.Err() != nil {
		return "", nil, ErrHeld
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	kernel, boot, ns, err := fx.hostIdentity()
	if err != nil || kernel == "" || boot == "" || ns == 0 {
		return "", nil, ErrHeld
	}
	outer, err := lockDirectory(spec.BackingDirectory)
	if err != nil {
		return "", nil, err
	}
	defer outer.Close()
	fd := int(outer.Fd())
	var st unix.Stat_t
	directory, err := statxDirMount(fd, unix.S_IFDIR)
	if err != nil || !directory.Valid() || unix.Fstat(fd, &st) != nil || st.Gid != 0 {
		return "", nil, ErrHeld
	}
	prefix := "idle-" + id
	image, normal := prefix+".img", spec.AllocationID+".img"
	intent, ready, claim, spent := prefix+"-intent.json", prefix+"-ready.json", prefix+"-claim.json", prefix+"-spent.json"
	owner := idleActive(spec.AllocationID)
	scope := idleScope(in)
	want := idleIntent{Operation: id, Scope: scope, Request: spec.AllocationID, Kernel: kernel, Boot: boot, Epoch: in.Epoch, Namespace: ns, Size: spec.AllocatedBytes, Directory: directory}
	if action == idleCancel {
		if digest != "" {
			return "", nil, ErrHeld
		}
		if !idleAbsent(parent, intent) {
			r, err := loadIdleReady(parent, ready, intent, want)
			if err != nil {
				return "", nil, ErrHeld
			}
			digest = r.digest()
		}
		action = idleWithdraw
	}
	receipt := idleSpent{Operation: id, Scope: scope, Request: spec.AllocationID, Boot: boot, Backing: digest, Directory: directory}
	owns := exactIdleRecord(parent, owner, id)
	// A receipt is durable before the lane may be reused. An old replay
	// never removes another preparation's ownership marker.
	finish := func() (string, *idleReady, error) {
		if !idleAbsent(outer, image) || parent.Sync() != nil {
			return "", nil, ErrHeld
		}
		if owns && (unix.Unlinkat(int(parent.Fd()), owner, 0) != nil || parent.Sync() != nil) {
			return "", nil, ErrHeld
		}
		return receipt.digest(), nil, nil
	}
	if !idleAbsent(parent, spent) {
		if action != idleWithdraw || !idleAbsent(parent, claim) {
			return "", nil, ErrHeld
		}
		var saved idleSpent
		raw, err := readRecord(parent, spent)
		if err != nil || json.Unmarshal(raw, &saved) != nil || !bytes.Equal(raw, canonical(saved)) {
			return "", nil, ErrHeld
		}
		if digest != "" {
			r, err := loadIdleReady(parent, ready, intent, want)
			if err != nil || r.digest() != digest {
				return "", nil, ErrHeld
			}
			receipt.File = r.File
		} else if !idleAbsent(parent, intent) || !idleAbsent(parent, ready) {
			return "", nil, ErrHeld
		}
		if saved != receipt {
			return "", nil, ErrHeld
		}
		return finish()
	}
	if !owns && !idleAbsent(parent, owner) {
		return "", nil, ErrHeld
	}
	claimed := !idleAbsent(parent, claim)
	if claimed && (action != idleTransfer || !exactIdleRecord(parent, claim, digest)) {
		return "", nil, ErrHeld
	}
	if !claimed && (!idleAbsent(parent, spec.AllocationID) || !idleAbsent(outer, normal)) {
		return "", nil, ErrHeld
	}
	if idleAbsent(parent, intent) {
		if owns || claimed || !idleAbsent(parent, ready) || !idleAbsent(outer, image) || digest != "" {
			return "", nil, ErrHeld
		}
		if action == idleWithdraw {
			if writeRecord(parent, spent, canonical(receipt)) != nil {
				return "", nil, ErrHeld
			}
			return finish()
		}
		if action != idlePrepare {
			return "", nil, ErrHeld
		}
		// Refuse insufficient capacity before journaling an attempt. Once
		// recorded, even a failed formatter must be independently reconciled.
		var fs unix.Statfs_t
		if unix.Fstatfs(fd, &fs) != nil || !backingFits(fs, in.Onboarding.MinFreeBytes, spec.AllocatedBytes) {
			return "", nil, errBackingHeadroom
		}
		want.UUID, err = randomUUIDv4()
		want.StartedAt = time.Now().UTC()
		if err != nil || writeRecord(parent, owner, canonical(id)) != nil || writeRecord(parent, intent, canonical(want)) != nil {
			return "", nil, ErrHeld
		}
		spec.BackingFileName = image
		file, mount, err := prepareBackingLocked(ctx, fd, spec, want.UUID, fx.allocEffects, in.Onboarding.MinFreeBytes, true)
		if err != nil {
			return "", nil, err
		}
		r := idleReady{Intent: want, File: mount}
		valid := verifyIdleFile(fd, image, file, r) && unix.Fsync(file) == nil
		if unix.Close(file) != nil || !valid || outer.Sync() != nil || ctx.Err() != nil || writeRecord(parent, ready, canonical(r)) != nil {
			return "", nil, ErrHeld
		}
		return r.digest(), &r, nil
	}
	r, err := loadIdleReady(parent, ready, intent, want)
	if !owns || err != nil {
		return "", nil, ErrHeld
	}
	if (action == idleWithdraw || action == idleTransfer) && r.digest() != digest {
		return "", nil, ErrHeld
	}
	name := image
	if claimed && idleAbsent(outer, image) {
		name = normal
	}
	mode := uint64(unix.O_RDONLY)
	if action == idleWithdraw || action == idleTransfer {
		mode = unix.O_RDWR
	}
	file, err := unix.Openat2(fd, name, &unix.OpenHow{Flags: mode | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return "", nil, ErrHeld
	}
	defer func() {
		if file >= 0 {
			unix.Close(file)
		}
	}()
	if !verifyIdleFile(fd, name, file, r) || ctx.Err() != nil {
		return "", nil, ErrHeld
	}
	if name == normal {
		if outer.Sync() != nil {
			return "", nil, ErrHeld
		}
		return digest, &r, nil
	}
	if _, _, found, err := fx.findBoundLoop(backingRecord{r.File}); err != nil || found {
		return "", nil, ErrHeld
	}
	switch action {
	case idlePrepare, idleRecover:
		return r.digest(), &r, nil
	case idleTransfer:
		var fs unix.Statfs_t
		if unix.Fstatfs(fd, &fs) != nil || !backingFits(fs, in.Onboarding.MinFreeBytes, 0) || !idleAbsent(outer, normal) {
			return "", nil, ErrHeld
		}
		if !idleExclusive(ctx, file, r, fx) {
			return "", nil, ErrHeld
		}
		if !claimed && writeRecord(parent, claim, canonical(digest)) != nil {
			return "", nil, ErrHeld
		}
		if !idleLeaseCurrent(ctx, file) || !verifyIdleFile(fd, image, file, r) || unix.Renameat2(fd, image, fd, normal, unix.RENAME_NOREPLACE) != nil ||
			outer.Sync() != nil || !verifyIdleFile(fd, normal, file, r) {
			return "", nil, ErrHeld
		}
		return digest, &r, nil
	case idleWithdraw:
		if !unlinkIdle(ctx, fd, image, file, r, fx) {
			return "", nil, ErrHeld
		}
		closeErr := unix.Close(file)
		file = -1
		if closeErr != nil || outer.Sync() != nil || !idleAbsent(outer, image) || fx.references(r.File, -1) != nil || ctx.Err() != nil {
			return "", nil, ErrHeld
		}
		if _, _, found, err := fx.findBoundLoop(backingRecord{r.File}); err != nil || found {
			return "", nil, ErrHeld
		}
		receipt.File = r.File
		if writeRecord(parent, spent, canonical(receipt)) != nil {
			return "", nil, ErrHeld
		}
		return finish()
	}
	return "", nil, ErrHeld
}

func verifyIdleFile(dir int, name string, fd int, r idleReady) bool {
	var st unix.Stat_t
	return r.File.Valid() && unix.Fstat(fd, &st) == nil && st.Blocks >= int64(r.Intent.Size/512) &&
		verifyBackingIdentity(fd, backingRecord{r.File}, r.Intent.Size, r.Intent.UUID) == nil &&
		cleanupProvesOwnedObject(dir, name, fd, r.File)
}

func idleLeaseCurrent(ctx context.Context, fd int) bool {
	lease, err := unix.FcntlInt(uintptr(fd), unix.F_GETLEASE, 0)
	return err == nil && lease == unix.F_WRLCK && ctx.Err() == nil
}

func idleExclusive(ctx context.Context, fd int, r idleReady, fx idleEffects) bool {
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		return false
	}
	return fx.references(r.File, fd) == nil && idleLeaseCurrent(ctx, fd)
}

func unlinkIdle(ctx context.Context, dir int, name string, fd int, r idleReady, fx idleEffects) bool {
	if !idleExclusive(ctx, fd, r, fx) || !verifyIdleFile(dir, name, fd, r) || unix.Unlinkat(dir, name, 0) != nil {
		return false
	}
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Nlink == 0 && idleLeaseCurrent(ctx, fd)
}

// seed runs under the ordinary allocation journal lock. Resume phase two
// with the original UUID and inode. A mismatch cannot fall back to formatting.
func (r idleReady) seed(dir *os.File, spec AllocateSpec) error {
	intent := allocationIntent{Spec: spec, FilesystemUUID: r.Intent.UUID, BootID: r.Intent.Boot, StartedAt: r.Intent.StartedAt}
	for _, entry := range []struct {
		name  string
		value any
	}{{"intent.json", intent}, {"backing.json", backingRecord{r.File}}} {
		if exactIdleRecord(dir, entry.name, entry.value) {
			continue
		}
		if !idleAbsent(dir, entry.name) || !idleAbsent(dir, "reservation.json") || !idleAbsent(dir, "bound.json") || writeRecord(dir, entry.name, canonical(entry.value)) != nil {
			return ErrHeld
		}
	}
	return dir.Sync()
}
