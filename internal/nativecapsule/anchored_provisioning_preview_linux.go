//go:build linux

package nativecapsule

import (
	"context"
	"encoding/json"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
	"golang.org/x/sys/unix"
)

// AnchoredProvisioningPreview is an internal, same-process binding between the
// original retained birth and the reviewed plan. It is neither a launch permit
// nor authority to allocate or publish. The only non-test caller checks the
// independently supplied digest against the canonical plan before pinning it.
type AnchoredProvisioningPreview struct {
	running *Running
	anchor  provisioningBirthAnchor
	plan    string
}

func (r *Running) PinAnchoredProvisioningPreview(ctx context.Context, plan string) (AnchoredProvisioningPreview, error) {
	if ctx == nil || ctx.Err() != nil || r == nil || r.staged == nil || r.staged.peer == nil ||
		r.clientClaimed == nil || !r.clientClaimed.Load() || !r.staged.peer.Executable(r.nativeSHA) {
		return AnchoredProvisioningPreview{}, ErrCapsule
	}
	a := r.staged.provisioningBirth
	if a.pinApprovedPlan(ctx, plan) != nil {
		return AnchoredProvisioningPreview{}, ErrCapsule
	}
	return AnchoredProvisioningPreview{running: r, anchor: a, plan: plan}, nil
}

func (p AnchoredProvisioningPreview) WriteStamp(ctx context.Context, plan string, complete bool) error {
	if ctx == nil || ctx.Err() != nil || plan != p.plan || p.running == nil || p.running.staged == nil ||
		p.running.staged.provisioningBirth != p.anchor || p.running.staged.peer == nil ||
		!p.running.staged.peer.Executable(p.running.nativeSHA) {
		return ErrCapsule
	}
	if p.anchor.writeExpectedStamp(ctx, plan, complete) != nil || !p.running.staged.peer.Executable(p.running.nativeSHA) || ctx.Err() != nil {
		p.Close()
		return ErrCapsule
	}
	return nil
}

// Close revokes the preview for this birth, not the already-written stamps.
// Staged still owns and closes the same reference in its normal cleanup.
func (p AnchoredProvisioningPreview) Close() { p.anchor.Close() }

func (p AnchoredProvisioningPreview) Verify(ctx context.Context, enrolled nativeegress.Birth) error {
	if p.running == nil || p.running.staged == nil || p.running.staged.provisioningBirth != p.anchor {
		return ErrCapsule
	}
	return p.running.verifyExecutionBoundaryPreview(ctx, enrolled, p.plan)
}

func (a provisioningBirthAnchor) writeExpectedStamp(ctx context.Context, plan string, complete bool) error {
	s := a.state
	if s == nil || ctx == nil || ctx.Err() != nil || !hash(plan) {
		return ErrCapsule
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.approvedPlan != plan || s.complete.file != nil ||
		(s.attempt.file != nil) != complete {
		return ErrCapsule
	}
	success := false
	defer func() {
		if !success {
			s.closeLocked()
		}
	}()
	if !s.birthAttached() || (complete && !s.attempt.current(int(s.birth.Fd()), s.uid, s.gid)) {
		return ErrCapsule
	}
	name := "provision-attempt.json"
	if complete {
		name = "provision-complete.json"
	}
	want, err := json.Marshal(provisioningRecord{Version: 1, BirthID: s.name, Digest: plan})
	if err != nil || ctx.Err() != nil {
		return ErrCapsule
	}
	fd, err := unix.Openat2(int(s.birth.Fd()), name, &unix.OpenHow{
		Flags: unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Mode:  0600, Resolve: provisioningPathRules,
	})
	if err != nil {
		return ErrCapsule
	}
	file, err := nameProvisioningFile(fd, name)
	if err != nil {
		return ErrCapsule
	}
	defer file.Close()
	n, err := file.Write(want)
	if err != nil || n != len(want) || file.Sync() != nil || s.birth.Sync() != nil {
		return ErrCapsule
	}
	created, ok := readProvisioningIdentity(fd, s.uid, s.gid, unix.S_IFREG, 0600)
	if !ok || created.mount != s.birthID.mount {
		return ErrCapsule
	}
	stamp, err := openProvisioningStamp(ctx, int(s.birth.Fd()), name, want, s.birthID.mount, s.uid, s.gid)
	if err != nil {
		return ErrCapsule
	}
	if file.Close() != nil || !sameProvisioningFile(created, stamp.id) || !s.birthAttached() ||
		(complete && !s.attempt.current(int(s.birth.Fd()), s.uid, s.gid)) || ctx.Err() != nil {
		stamp.file.Close()
		return ErrCapsule
	}
	if complete {
		s.complete = stamp
	} else {
		s.attempt = stamp
	}
	success = true
	return nil
}

// verifyCommitted proves the two entries are still the actual writer-held
// entries, not newly opened matching copies. Empty expected is reserved for the
// existing budget-seal call, which uses this birth's pre-write plan pin.
func (a provisioningBirthAnchor) verifyCommitted(ctx context.Context, expected string) error {
	s := a.state
	if s == nil || ctx == nil || ctx.Err() != nil {
		return ErrCapsule
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.approvedPlan == "" || (expected != "" && expected != s.approvedPlan) ||
		s.attempt.file == nil || s.complete.file == nil {
		return ErrCapsule
	}
	if !s.birthAttached() ||
		readAnchoredProvisioning(ctx, s.parent, s.birth, s.name, s.approvedPlan, s.uid, s.gid) != nil ||
		!s.attempt.current(int(s.birth.Fd()), s.uid, s.gid) ||
		!s.complete.current(int(s.birth.Fd()), s.uid, s.gid) || !s.birthAttached() || ctx.Err() != nil {
		s.closeLocked()
		return ErrCapsule
	}
	return nil
}
