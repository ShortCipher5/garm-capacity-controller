//go:build linux

package nativecapsule

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Inject ordinary file inodes directly into the pin state machine. This
// exercises os.SameFile without creating an admin listener in unit tests.
func adminSocketFixture(t *testing.T, path string) adminSocketSample {
	t.Helper()
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return adminSocketSample{info: info}
}

func TestAdminSocketContinuityStartupAndReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "admin")
	var s adminSocketContinuity
	if s.permits(sampleAdminSocket(path)) {
		t.Fatal("missing startup socket accepted")
	}
	first := adminSocketFixture(t, path)
	other := adminSocketFixture(t, filepath.Join(dir, "other"))
	if !s.permits(first) || s.bindAuthenticated(first, other) {
		t.Fatal("unstable unauthenticated startup path gained a pin")
	}
	if !s.permits(first) || !s.bindAuthenticated(first, first) {
		t.Fatal("initial verified connection refused")
	}
	if s.permits(other) || s.permits(first) || s.bindAuthenticated(first, first) {
		t.Fatal("replacement did not permanently disable transport")
	}
}

func TestAdminSocketContinuityMissingAndSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "admin")
	first := adminSocketFixture(t, path)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if sample := sampleAdminSocket(link); !sample.absentOrInvalid || sample.info != nil {
		t.Fatal("followed a symlink to a socket")
	}
	var s adminSocketContinuity
	if !s.bindAuthenticated(first, first) || s.bindAuthenticated(first, sampleAdminSocket(link)) || s.permits(first) {
		t.Fatal("missing post-dial socket did not latch")
	}
}

func TestAdminSocketContinuityConcurrentFirstPin(t *testing.T) {
	dir := t.TempDir()
	a := adminSocketFixture(t, filepath.Join(dir, "a"))
	b := adminSocketFixture(t, filepath.Join(dir, "b"))
	var s adminSocketContinuity
	if !s.permits(a) || !s.permits(b) {
		t.Fatal("pre-authentication sampling must not pin")
	}
	out := make(chan bool, 2)
	var wg sync.WaitGroup
	for _, v := range []adminSocketSample{a, b} {
		wg.Add(1)
		go func(info adminSocketSample) {
			defer wg.Done()
			out <- s.bindAuthenticated(info, info)
		}(v)
	}
	wg.Wait()
	if first, second := <-out, <-out; first == second || s.permits(a) || s.permits(b) {
		t.Fatal("concurrent identity disagreement did not leave one first pin and permanent refusal")
	}
}

func TestAdminSocketContinuityUnavailableDoesNotLatch(t *testing.T) {
	first := adminSocketFixture(t, filepath.Join(t.TempDir(), "admin"))
	var s adminSocketContinuity
	if !s.bindAuthenticated(first, first) {
		t.Fatal("initial verified connection refused")
	}
	unavailable := classifyAdminSocketSample(nil, os.ErrPermission)
	if s.permits(unavailable) || s.bindAuthenticated(first, unavailable) {
		t.Fatal("access error allowed dial")
	}
	if !s.permits(first) || !s.bindAuthenticated(first, first) {
		t.Fatal("access error falsely latched a replacement")
	}
}

func TestAdminSocketContinuityPostPinDisappearance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin")
	first := adminSocketFixture(t, path)
	var s adminSocketContinuity
	if !s.bindAuthenticated(first, first) {
		t.Fatal("initial verified connection refused")
	}
	if err := os.Rename(path, path+".moved"); err != nil {
		t.Fatal(err)
	}
	if s.permits(sampleAdminSocket(path)) {
		t.Fatal("post-pin disappearance accepted")
	}
	if err := os.Rename(path+".moved", path); err != nil {
		t.Fatal(err)
	}
	restored, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.permits(adminSocketSample{info: restored}) {
		t.Fatal("restoring the original inode cleared the terminal latch")
	}
}

type testSocketModeInfo struct{ os.FileInfo }

func (i testSocketModeInfo) Mode() os.FileMode { return os.ModeSocket | 0600 }

func TestAdminSocketClassification(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin")
	first := adminSocketFixture(t, path)
	if sample := sampleAdminSocket(path); !sample.absentOrInvalid || sample.info != nil {
		t.Fatal("regular file accepted")
	}
	if sample := classifyAdminSocketSample(testSocketModeInfo{first.info}, nil); sample.absentOrInvalid || sample.info == nil {
		t.Fatal("socket mode refused")
	}
}
