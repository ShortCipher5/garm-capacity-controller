//go:build linux

package nativeapi

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"testing"
)

func TestGuardedDirDaemonExecutablePinsRunningBinary(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the daemon executable fixture requires a root-owned process")
	}
	local, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, local); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	executable, pin, err := pinDirDaemonExecutable(t.Context(), pid, 0, hex.EncodeToString(digest.Sum(nil)))
	if err != nil {
		t.Fatalf("running executable failed verification: %v", err)
	}
	defer executable.Close()
	if !matchesDirDaemonExecutable(pid, 0, pin) {
		t.Fatal("running executable lost its pinned identity")
	}
	if _, _, err := pinDirDaemonExecutable(t.Context(), pid, 0, strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong executable digest was accepted")
	}
	path, err := os.CreateTemp(t.TempDir(), "substituted-executable")
	if err != nil {
		t.Fatal(err)
	}
	defer path.Close()
	other, err := path.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if matchesDirDaemonExecutable(pid, 0, other) {
		t.Fatal("different executable file identity was accepted")
	}
}
