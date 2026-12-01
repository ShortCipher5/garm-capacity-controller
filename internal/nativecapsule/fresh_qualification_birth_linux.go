//go:build linux && garm_disposable_qualification

package nativecapsule

import "context"

// CheckFreshAnchoredQualificationBirth is a read-only preflight in the
// qualification build. It cannot start a capsule, reserve authority, or
// reconstruct an anchor from a pathname. Provisioning still consumes the
// original shared Client claim and writes only through the retained anchor.
func (r *Running) CheckFreshAnchoredQualificationBirth(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || r == nil || r.staged == nil || r.staged.peer == nil ||
		r.clientClaimed == nil || r.clientClaimed.Load() || !r.staged.peer.Executable(r.nativeSHA) ||
		!r.staged.provisioningBirth.currentDirectory(ctx) {
		return ErrCapsule
	}
	if r.clientClaimed.Load() || !r.staged.peer.Executable(r.nativeSHA) || ctx.Err() != nil {
		return ErrCapsule
	}
	return nil
}
