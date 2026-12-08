package testsupport

import (
	"os"
	"testing"
)

// ProtectedTempDir supplies a private fixture for services whose production
// path validation also checks ancestors. Test scratch space under /tmp or a
// group-writable source tree cannot satisfy that validation.
func ProtectedTempDir(t testing.TB) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(home, ".capacity-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
