//go:build linux

package admission

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestPostTerminalHeldGatewayLocalAbsence(t *testing.T) {
	base := filepath.Join(t.TempDir(), "control/deployment/controller-config")
	if e := os.MkdirAll(base, 0700); e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(base)
	if e != nil {
		t.Fatal(e)
	}
	st := info.Sys().(*syscall.Stat_t)
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		t.Fatal(e)
	}
	r := PostTerminalHeldGatewayReview{ConfigDirectory: base, ConfigDirectoryDevice: uint64(st.Dev), ConfigDirectoryInode: st.Ino, ConfigDirectoryUID: st.Uid, ConfigDirectoryGID: st.Gid, BootID: strings.TrimSpace(string(boot))}
	if !r.CheckLocalAbsence() {
		t.Fatal("empty local fixture directory rejected")
	}
	target := filepath.Join(base, "gateway.json")
	if e := os.WriteFile(target, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if r.CheckLocalAbsence() {
		t.Fatal("existing native config accepted")
	}
	if e := os.Remove(target); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Join(base, "absent"), target); e != nil {
		t.Fatal(e)
	}
	if r.CheckLocalAbsence() {
		t.Fatal("dangling native config symlink accepted")
	}
	if e := os.Remove(target); e != nil {
		t.Fatal(e)
	}
	r.ConfigDirectoryInode++
	if r.CheckLocalAbsence() {
		t.Fatal("different custody accepted")
	}
}
