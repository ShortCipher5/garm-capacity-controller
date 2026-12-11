//go:build linux

package dirintake

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerationMediationCAOriginalOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	a := strings.Repeat("1", 64)
	if _, err := GenerationMediationCA(dir, a, false); err == nil {
		t.Fatal("missing original key accepted")
	}
	ca, err := GenerationMediationCA(dir, a, true)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := GenerationMediationCA(dir, a, false)
	if err != nil || replay.SHA256() != ca.SHA256() {
		t.Fatalf("original CA replay %v", err)
	}
	if _, err := GenerationMediationCA(dir, strings.Repeat("2", 64), true); err == nil {
		t.Fatal("foreign allocation reused key")
	}
	info, err := os.Lstat(filepath.Join(dir, "mediation-ca.json"))
	if err != nil || info.Mode() != 0600 {
		t.Fatal("private CA mode")
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); !os.IsNotExist(err) {
		t.Fatal("CA modified broker state")
	}
}
