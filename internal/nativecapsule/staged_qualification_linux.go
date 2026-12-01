//go:build linux && garm_disposable_qualification

package nativecapsule

import (
	"context"
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capsulepeer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeboundary"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedevice"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
	"golang.org/x/sys/unix"
)

// StartAnchoredQualification selects the existing explicitly anchored start.
// It is available only in the disposable qualification build, assumes
// separately authorized initial host staging, and does not release Incus.
func StartAnchoredQualification(ctx context.Context, c Configuration, limits nativeboundary.Observation, devices nativedevice.Boundary, budgets capsulepeer.PartitionSpec, artifacts nativezfs.HostArtifactRoot) (*Staged, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrCapsule
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, ErrCapsule
	}
	return startWithAnchoredProvisioningPreview(ctx, c, limits, devices, budgets, artifacts)
}

// CheckPausedAnchoredQualification reads the real paused peer, its original
// birth directory and kernel namespaces. The typed ZFS and egress births must
// recheck independently and refer to that exact peer scope. No bootstrap
// command, resource write, or lease follows from this method.
func (s *Staged) CheckPausedAnchoredQualification(ctx context.Context, launcherSHA string, storage nativezfs.Birth, egress nativeegress.Birth) error {
	if ctx == nil || ctx.Err() != nil || s == nil || s.peer == nil || s.partition == nil ||
		!hash(launcherSHA) || s.stageSHA != launcherSHA || !hash(s.birth.BirthID) ||
		s.peer.BirthID() != s.birth.BirthID || !s.peer.Paused() ||
		!s.provisioningBirth.currentDirectory(ctx) {
		return ErrCapsule
	}
	st, net := storage.Record(), egress.Record()
	if st.CapsuleID != s.birth.BirthID || st.MappedUID != s.peer.UID() || st.MappedGID != s.peer.GID() ||
		net.BirthID != s.birth.BirthID || net.PolicyDigest != egress.Policy().Digest() ||
		!qualificationNamespaceMatches(s.peer.UserNamespace, st.UserNamespace) ||
		!qualificationNamespaceMatches(s.peer.NetworkNamespace, net.Namespace) {
		return ErrCapsule
	}
	if s.partition.recheck(ctx) != nil || storage.Recheck(ctx) != nil || egress.Recheck(ctx) != nil {
		return ErrCapsule
	}
	artifact, err := s.artifacts.Observe(ctx)
	if err != nil || !artifact.Fresh() || !s.peer.Paused() ||
		!s.provisioningBirth.currentDirectory(ctx) || ctx.Err() != nil {
		return ErrCapsule
	}
	return nil
}

func qualificationNamespaceMatches(get func() (*os.File, error), expected uint64) bool {
	if expected == 0 {
		return false
	}
	f, err := get()
	if err != nil || f == nil {
		return false
	}
	defer f.Close()
	var st unix.Stat_t
	return unix.Fstat(int(f.Fd()), &st) == nil && st.Ino == expected
}
