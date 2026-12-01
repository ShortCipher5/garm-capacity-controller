//go:build linux && garm_disposable_qualification

package nativedevice

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeboundary"
	"golang.org/x/sys/unix"
)

// VerifyHeldQualificationParent compares a caller-held directory to the actual
// original pre-birth cgroup directory held by this Boundary. It neither returns
// a descriptor nor installs or qualifies a device boundary.
func (b Boundary) VerifyHeldQualificationParent(ctx context.Context, fd int, observed nativeboundary.Observation) error {
	if ctx == nil || ctx.Err() != nil || fd < 0 || !observed.Valid() || b.state == nil {
		return ErrDevice
	}
	s := b.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.group == nil || observed.RootInode() != s.record.CgroupID ||
		observed.NamespaceInode() != s.record.NamespaceID || observed.Limits() != s.limits.Limits() {
		return ErrDevice
	}
	f := int(s.group.Fd())
	var actual, retained unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &actual) != nil || unix.Fstat(f, &retained) != nil ||
		actual.Mode&unix.S_IFMT != unix.S_IFDIR || retained.Mode&unix.S_IFMT != unix.S_IFDIR ||
		actual.Nlink == 0 || retained.Nlink == 0 ||
		actual.Dev != retained.Dev || actual.Ino != retained.Ino || actual.Ino != s.record.CgroupID ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC || ctx.Err() != nil {
		return ErrDevice
	}
	return nil
}
