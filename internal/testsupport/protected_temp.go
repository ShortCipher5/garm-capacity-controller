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
	root := os.Getenv("GARM_TEST_PROTECTED_DIR")
	if root == "" {
		var err error
		root, err = os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.MkdirTemp(root, ".capacity-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
