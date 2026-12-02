//go:build linux

package nativecapsule

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
)

// CheckOwnerPreviewEgress compares independent immutable enrollment with the
// actual held peer/egress birth and rechecks it against the kernel. It cannot
// grant an API owner claim, change transport paths, or repair egress.
func (r *Running) CheckOwnerPreviewEgress(ctx context.Context, enrolled nativeegress.Birth) error {
	if ctx == nil || ctx.Err() != nil || r == nil || r.staged == nil || r.staged.peer == nil ||
		!hash(r.BirthID()) || r.staged.peer.BirthID() != r.BirthID() ||
		!r.staged.peer.Executable(r.nativeSHA) || r.network.Record() != enrolled.Record() ||
		enrolled.Record().Namespace == 0 || enrolled.Policy().Digest() != r.EgressDigest() ||
		enrolled.Recheck(ctx) != nil || ctx.Err() != nil || !r.staged.peer.Executable(r.nativeSHA) {
		return ErrCapsule
	}
	return nil
}
