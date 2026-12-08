//go:build linux

package nativedomain

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestDirPreflightReadsExactExecutablesWithoutExecuting(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected root fixture requires root")
	}
	root := testsupport.ProtectedTempDir(t)
	fixture := func(name string, contents []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, contents, 0700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	binary, launcher := []byte("reviewed daemon bytes"), []byte("reviewed launcher bytes")
	exe, helper := fixture("daemon", binary), fixture("launcher", launcher)
	binPin, helperPin := nativeidentity.Fingerprint(binary), nativeidentity.Fingerprint(launcher)
	if err := VerifyPinnedExecutables(t.Context(), exe, helper, binPin, helperPin); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedExecutables(t.Context(), exe, helper, helperPin, binPin); err == nil {
		t.Fatal("swapped executable pins were accepted")
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedExecutables(t.Context(), link, helper, binPin, helperPin); err == nil {
		t.Fatal("substituted executable symlink was accepted")
	}
}
