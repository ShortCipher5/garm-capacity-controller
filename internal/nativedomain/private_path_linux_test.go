//go:build linux

package nativedomain

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPrivateDomainDirectoriesRejectDrift(t *testing.T) {
	outer := filepath.Join(t.TempDir(), "outer")
	incus := filepath.Join(outer, "incus")
	if err := os.MkdirAll(incus, 0700); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	birth, err := readPrivateDomainDirectories(outer, uid)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readPrivateDomainDirectories(outer, uid)
	if err != nil || !birth.matches(got) {
		t.Fatalf("private original directories rejected: %v", err)
	}
	for _, path := range []string{outer, incus} {
		if err := os.Chmod(path, 0770); err != nil {
			t.Fatal(err)
		}
		if _, err := readPrivateDomainDirectories(outer, uid); !errors.Is(err, ErrDomain) {
			t.Fatalf("exposed %s permitted: %v", path, err)
		}
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(incus, incus+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(incus+"-old", incus); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateDomainDirectories(outer, uid); !errors.Is(err, ErrDomain) {
		t.Fatalf("symlink permitted: %v", err)
	}
	if err := os.Remove(incus); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(incus, 0700); err != nil {
		t.Fatal(err)
	}
	got, err = readPrivateDomainDirectories(outer, uid)
	if err != nil || birth.matches(got) {
		t.Fatalf("replacement private child matched original: %v", err)
	}
}

// Hosted-root optional: a real Linux process with no supplementary group
// cannot reach a world-writable daemon socket hidden behind the private path.
// This is a DAC test, not Incus, owner-generation, or no-replace qualification.
func TestPrivateDomainSocketRejectsUnprivilegedProcess(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a disposable root-owned host or hosted fixture")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	parent, err := os.MkdirTemp("/run", "garm-domain-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	if err = os.Chmod(parent, 0755); err != nil {
		t.Fatal(err)
	}
	outer := filepath.Join(parent, "outer")
	incus := filepath.Join(outer, "incus")
	if err = os.MkdirAll(incus, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(incus, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(incus, "unix.socket")
	socket, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	if err = os.Chmod(path, 0777); err != nil {
		t.Fatal(err)
	}
	connect := func() string {
		t.Helper()
		proc := exec.Command(python, "-I", "-S", "-c", `import errno, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(sys.argv[1])
except PermissionError as exc:
    if exc.errno != errno.EACCES:
        raise
    print("denied")
else:
    print("connected")`, path)
		proc.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
		output, err := proc.CombinedOutput()
		if err != nil {
			t.Fatalf("unprivileged probe failed: %v: %s", err, output)
		}
		return string(output)
	}
	if got := connect(); got != "denied\n" {
		t.Fatalf("private socket was not excluded: %q", got)
	}
	if err = os.Chmod(outer, 0711); err != nil {
		t.Fatal(err)
	}
	if got := connect(); got != "connected\n" {
		t.Fatalf("positive socket control failed: %q", got)
	}
	if _, err := readPrivateDomainDirectories(outer, 0); !errors.Is(err, ErrDomain) {
		t.Fatalf("exposed path still passed owner preflight: %v", err)
	}
}
