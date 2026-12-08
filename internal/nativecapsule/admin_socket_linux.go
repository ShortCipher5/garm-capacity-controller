//go:build linux

package nativecapsule

import (
	"errors"
	"os"
	"sync"
)

// adminSocketContinuity checks sampled filesystem identity around an
// authenticated dial. It neither excludes other writers nor detects an
// unobserved replacement or inode reuse. Unavailable evidence refuses the
// current dial. An observed mismatch or absence after the first authenticated
// pin permanently disables this transport.
type adminSocketContinuity struct {
	mu     sync.Mutex
	pinned os.FileInfo
	failed bool
}

type adminSocketSample struct {
	info            os.FileInfo
	absentOrInvalid bool
}

func sampleAdminSocket(path string) adminSocketSample {
	return classifyAdminSocketSample(os.Lstat(path))
}

func classifyAdminSocketSample(info os.FileInfo, err error) adminSocketSample {
	if err != nil {
		return adminSocketSample{absentOrInvalid: errors.Is(err, os.ErrNotExist)}
	}
	if info == nil {
		return adminSocketSample{}
	}
	if info.Mode()&os.ModeType != os.ModeSocket {
		return adminSocketSample{absentOrInvalid: true}
	}
	return adminSocketSample{info: info}
}

func (s *adminSocketContinuity) permits(sample adminSocketSample) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.permitsLocked(sample)
}

func (s *adminSocketContinuity) permitsLocked(sample adminSocketSample) bool {
	if s.failed {
		return false
	}
	if s.pinned != nil && (sample.absentOrInvalid || (sample.info != nil && !os.SameFile(s.pinned, sample.info))) {
		s.failed = true
		return false
	}
	return sample.info != nil
}

// bindAuthenticated is called only after socket peer credentials and pinned
// process executable were checked. A simultaneous first dial cannot overwrite
// the first pin, and a pre-authentication sample alone can never pin it.
func (s *adminSocketContinuity) bindAuthenticated(before, after adminSocketSample) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.permitsLocked(before) || !s.permitsLocked(after) {
		return false
	}
	if !os.SameFile(before.info, after.info) {
		return false
	}
	s.pinned = after.info
	return true
}
