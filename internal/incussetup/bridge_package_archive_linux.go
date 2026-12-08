//go:build linux

package incussetup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var errBridgePackageArchive = errors.New("reviewed bridge package archive unavailable")

// This is custody of bytes matching one independently reviewed package row,
// not proof of trusted installation state or permission to run dpkg.
type heldBridgePackageArchive struct {
	state *bridgePackageArchiveState
}
type bridgePackageArchiveState struct {
	mu         sync.Mutex
	file       *os.File
	review     BridgeDependencyReview
	stagedAt   time.Time
	deadline   time.Time
	originDone <-chan struct{}
}

// VerifyLocalArchive checks server-owned artifact bytes for this exact
// inspection. It closes the sealed copy before returning a display result.
// This API gives no package-state evidence or install authority.
func (r BridgeDependencyReview) VerifyLocalArchive(ctx context.Context, path string) BridgeDependencyReview {
	return r.verifyLocalArchiveAt(ctx, path, time.Now)
}

func (r BridgeDependencyReview) verifyLocalArchiveAt(ctx context.Context, path string, now func() time.Time) BridgeDependencyReview {
	r.archiveVerified = false
	if ctx == nil || ctx.Err() != nil || !r.current(now()) ||
		len(path) > 4096 || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return r
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return r
	}
	source := os.NewFile(uintptr(fd), "bridge-package-review")
	defer source.Close()
	var meta unix.Stat_t
	if unix.Fstat(fd, &meta) != nil || meta.Uid != uint32(os.Geteuid()) || meta.Mode&0077 != 0 {
		return r
	}
	held, err := stageBridgePackageArchiveAt(ctx, source, r, now)
	r.archiveVerified = err == nil && held.close() == nil && ctx.Err() == nil && r.current(now())
	return r
}

// stageBridgePackageArchive borrows source for the call. It neither closes it
// nor uses its name or changes its offset. The trusted caller must not close
// or duplicate ownership concurrently. Context is checked between filesystem
// operations, not enforced within a stalled kernel read.
func stageBridgePackageArchive(ctx context.Context, source *os.File, review BridgeDependencyReview) (heldBridgePackageArchive, error) {
	return stageBridgePackageArchiveAt(ctx, source, review, time.Now)
}

func stageBridgePackageArchiveAt(ctx context.Context, source *os.File, review BridgeDependencyReview, now func() time.Time) (heldBridgePackageArchive, error) {
	var empty heldBridgePackageArchive
	if ctx == nil || ctx.Err() != nil || source == nil || now == nil {
		return empty, errBridgePackageArchive
	}
	start := now()
	deadline, _ := ctx.Deadline()
	if !bridgePackageArchiveCurrent(ctx, review, start, start, deadline) {
		return empty, errBridgePackageArchive
	}
	p := review.input.Package()
	before, err := bridgePackageSourceState(source)
	if err != nil || before.size != p.Size {
		return empty, errBridgePackageArchive
	}
	writer, err := unix.MemfdCreate("garm-bridge-package", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return empty, errBridgePackageArchive
	}
	defer func() {
		if writer >= 0 {
			_ = unix.Close(writer)
		}
	}()
	digest := sha256.New()
	var buf [bridgeDPKGReadChunk]byte
	latest := start
	for off := int64(0); off < p.Size; {
		checked := now()
		if !bridgePackageArchiveCurrent(ctx, review, checked, latest, deadline) {
			return empty, errBridgePackageArchive
		}
		latest = checked
		n := int(min(p.Size-off, int64(len(buf))))
		if got, e := source.ReadAt(buf[:n], off); e != nil || got != n {
			return empty, errBridgePackageArchive
		}
		_, _ = digest.Write(buf[:n])
		for remaining := buf[:n]; len(remaining) > 0; {
			if ctx.Err() != nil {
				return empty, errBridgePackageArchive
			}
			wrote, e := unix.Write(writer, remaining)
			if e != nil || wrote <= 0 || wrote > len(remaining) {
				return empty, errBridgePackageArchive
			}
			remaining = remaining[wrote:]
		}
		off += int64(n)
	}
	if ctx.Err() != nil {
		return empty, errBridgePackageArchive
	}
	if n, e := source.ReadAt(buf[:1], p.Size); n != 0 || !errors.Is(e, io.EOF) {
		return empty, errBridgePackageArchive
	}
	after, err := bridgePackageSourceState(source)
	if err != nil || before != after || hex.EncodeToString(digest.Sum(nil)) != p.SHA256 {
		return empty, errBridgePackageArchive
	}
	if _, err := unix.FcntlInt(uintptr(writer), unix.F_ADD_SEALS, bridgeDPKGWorkerRequestSeals); err != nil {
		return empty, errBridgePackageArchive
	}
	var original, actual unix.Stat_t
	if unix.Fstat(writer, &original) != nil {
		return empty, errBridgePackageArchive
	}
	// Only reopen our already held anonymous file, never the original path.
	reader, err := unix.Open("/proc/self/fd/"+strconv.Itoa(writer), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return empty, errBridgePackageArchive
	}
	defer func() {
		if reader >= 0 {
			_ = unix.Close(reader)
		}
	}()
	seals, sealErr := unix.FcntlInt(uintptr(reader), unix.F_GET_SEALS, 0)
	flags, flagsErr := unix.FcntlInt(uintptr(reader), unix.F_GETFL, 0)
	fdflags, fdErr := unix.FcntlInt(uintptr(reader), unix.F_GETFD, 0)
	offset, offsetErr := unix.Seek(reader, 0, io.SeekCurrent)
	if unix.Fstat(reader, &actual) != nil || actual.Dev != original.Dev || actual.Ino != original.Ino ||
		actual.Size != p.Size || actual.Mode&unix.S_IFMT != unix.S_IFREG || actual.Mode&0111 != 0 ||
		actual.Nlink != 0 || sealErr != nil || seals != bridgeDPKGWorkerRequestSeals ||
		flagsErr != nil || flags&(unix.O_ACCMODE|unix.O_PATH) != unix.O_RDONLY ||
		fdErr != nil || fdflags&unix.FD_CLOEXEC == 0 || offsetErr != nil || offset != 0 {
		return empty, errBridgePackageArchive
	}
	err = unix.Close(writer)
	writer = -1
	finish := now()
	if err != nil || ctx.Err() != nil || !bridgePackageArchiveCurrent(ctx, review, finish, latest, deadline) {
		return empty, errBridgePackageArchive
	}
	f := os.NewFile(uintptr(reader), "garm-bridge-package")
	if f == nil {
		return empty, errBridgePackageArchive
	}
	reader = -1
	return heldBridgePackageArchive{state: &bridgePackageArchiveState{file: f, review: review, stagedAt: finish, deadline: deadline, originDone: ctx.Done()}}, nil
}

func bridgePackageSourceState(f *os.File) (bridgeDPKGDescriptorState, error) {
	var empty bridgeDPKGDescriptorState
	v, e := bridgeDPKGStat(f)
	if e != nil || v.mode&unix.S_IFMT != unix.S_IFREG || v.links != 1 || v.ino == 0 {
		return empty, errBridgePackageArchive
	}
	control, e := f.SyscallConn()
	if e != nil {
		return empty, errBridgePackageArchive
	}
	var flags int
	var flagErr error
	if e := control.Control(func(fd uintptr) { flags, flagErr = unix.FcntlInt(fd, unix.F_GETFL, 0) }); e != nil || flagErr != nil || flags&(unix.O_ACCMODE|unix.O_PATH) != unix.O_RDONLY {
		return empty, errBridgePackageArchive
	}
	return v, nil
}

func (h heldBridgePackageArchive) detach() *os.File {
	if h.state == nil {
		return nil
	}
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	f := h.state.file
	h.state.file = nil
	return f
}

func (h heldBridgePackageArchive) close() error {
	if f := h.detach(); f != nil {
		return f.Close()
	}
	return nil
}

// take transfers sole local custody once, within the original inspection and
// caller deadline. A different or stale inspection burns the candidate. The
// inspection nonce is not an install approval or durable attempt identity.
// The final origin cancellation check is the transfer boundary. Cancellation
// after that boundary cannot revoke a file the receiver now owns; the receiver
// must apply its own cancellation and authority checks before any later use.
func (h heldBridgePackageArchive) take(ctx context.Context, expected BridgeDependencyReview) (*os.File, error) {
	return h.takeAt(ctx, expected, time.Now)
}

func (h heldBridgePackageArchive) takeAt(ctx context.Context, expected BridgeDependencyReview, clock func() time.Time) (*os.File, error) {
	f := h.detach()
	if f == nil {
		return nil, errBridgePackageArchive
	}
	if clock == nil {
		return nil, errors.Join(errBridgePackageArchive, f.Close())
	}
	now := clock()
	review := h.state.review
	if review.host != expected.host || review.start != expected.start || review.expiry != expected.expiry ||
		review.input.DocumentSHA256() != expected.input.DocumentSHA256() ||
		review.input.Package() != expected.input.Package() ||
		!bridgePackageArchiveCurrent(ctx, expected, now, h.state.stagedAt, h.state.deadline) ||
		!bridgePackageArchiveCurrent(ctx, review, now, h.state.stagedAt, h.state.deadline) {
		return nil, errors.Join(errBridgePackageArchive, f.Close())
	}
	// The descriptor is detached at this point, so a refusal burns every alias.
	// Observe the originating cancellation last, immediately before transfer.
	select {
	case <-h.state.originDone:
		return nil, errors.Join(errBridgePackageArchive, f.Close())
	default:
		return f, nil
	}
}

// Source-stage and handoff both use the existing two-clock review semantics.
// Independent suite expiry is enforced by review.current; an omitted suite
// expiry never widens the inspection deadline.
func bridgePackageArchiveCurrent(ctx context.Context, review BridgeDependencyReview, now, lower, stagingDeadline time.Time) bool {
	if ctx == nil || ctx.Err() != nil || now.Before(lower) || now.Round(0).Before(lower.Round(0)) ||
		!review.current(now) || !bridgeCanonicalSHA256(review.host.ObservationNonce) {
		return false
	}
	for _, cutoff := range [...]time.Time{stagingDeadline, bridgePackageContextDeadline(ctx)} {
		if !cutoff.IsZero() && (!now.Before(cutoff) || !now.Round(0).Before(cutoff.Round(0))) {
			return false
		}
	}
	return true
}

func bridgePackageContextDeadline(ctx context.Context) time.Time {
	deadline, _ := ctx.Deadline()
	return deadline
}
