//go:build linux

package nativecapsule

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPrivateAdminRequiresSameRestrictedZFSMount(t *testing.T) {
	root := unix.Statx_t{Mask: unix.STATX_BASIC_STATS | unix.STATX_MNT_ID, Mnt_id: 10,
		Uid: 100000000, Gid: 100000000, Ino: 22, Mode: unix.S_IFDIR | 0700}
	directory, socket := root, root
	directory.Ino, socket.Ino = 23, 24
	socket.Mode, socket.Nlink = unix.S_IFSOCK|0660, 1
	if !privateAdminStats(root, directory, socket, root.Uid, root.Gid) {
		t.Fatal("verified private pathname rejected")
	}
	for _, change := range []func(*unix.Statx_t, *unix.Statx_t, *unix.Statx_t){
		func(r, _, _ *unix.Statx_t) { r.Mode = unix.S_IFDIR | 0755 },
		func(_, d, _ *unix.Statx_t) { d.Mode = unix.S_IFDIR | 0710 },
		func(_, d, _ *unix.Statx_t) { d.Mnt_id++ },
		func(_, _, s *unix.Statx_t) { s.Uid++ },
		func(_, _, s *unix.Statx_t) { s.Mode = unix.S_IFLNK | 0777 },
	} {
		a, b, c := root, directory, socket
		change(&a, &b, &c)
		if privateAdminStats(a, b, c, root.Uid, root.Gid) {
			t.Fatal("unsafe socket pathname accepted")
		}
	}
}

func TestKernelKeepsAdminSocketBehindDirectoryPermissions(t *testing.T) {
	if path := os.Getenv("CAPSULE_DAC_FIXTURE_SOCKET"); path != "" {
		c, err := net.DialTimeout("unix", path, time.Second)
		if c != nil {
			c.Close()
		}
		if os.Getenv("CAPSULE_DAC_FIXTURE_CHECK") == "denied" {
			if !errors.Is(err, unix.EACCES) {
				t.Fatalf("foreign process expected a kernel DAC refusal: %v", err)
			}
		} else if err != nil {
			t.Fatalf("DAC positive control could not reach the test socket: %v", err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("changing credentials of the local test subprocess requires root")
	}
	// The dropped-credential child must reach the executable and test the
	// admin directory itself, even when the caller's TMPDIR is private.
	dir, err := os.MkdirTemp("/tmp", "garm-capsule-dac-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	admin := filepath.Join(dir, "admin")
	path := filepath.Join(admin, "unix.socket")
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(admin, 0700); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	helper := filepath.Join(dir, "test-client")
	file, err := os.OpenFile(helper, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(file, self)
	if err := file.Close(); copyErr != nil || err != nil {
		t.Fatalf("copy fixture executable: %v %v", copyErr, err)
	}
	if err := os.Chmod(helper, 0755); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), helper, "-test.run=^TestKernelKeepsAdminSocketBehindDirectoryPermissions$")
		// Keep the socket's group so only the private directory's mode
		// distinguishes this process from its owner.
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 0}}
		cmd.Env = []string{"CAPSULE_DAC_FIXTURE_SOCKET=" + path, "CAPSULE_DAC_FIXTURE_CHECK=" + want}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("DAC fixture %s: %v %s", want, err, out)
		}
	}
	check("denied")
	if err := os.Chmod(admin, 0750); err != nil {
		t.Fatal(err)
	}
	check("allowed")
}

func TestConfinementRejectsNativeLibraryOverlayAndForeignRuntime(t *testing.T) {
	raw := "1 0 7:0 / / ro - ext4 /dev/loop0 ro\n" +
		"2 1 0:2 / /proc rw - proc proc rw\n" +
		"3 1 0:3 / /run rw - tmpfs tmpfs rw\n" +
		"4 1 0:4 / " + RuntimeRoot + " rw - zfs dedicated/birth/runtime rw\n"
	const incoming = "5 3 0:5 /propagate/exact-birth /run/host/incoming ro - tmpfs tmpfs rw\n"
	const export = "6 3 0:6 / /run/host/unix-export rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n"
	tunnels := nspawnTunnels{"0:5", "/propagate/exact-birth", "0:6"}
	boundary := raw + incoming + export
	if !confinedMounts(boundary, 4, "dedicated/birth/runtime", tunnels) {
		t.Fatal("valid launcher mount topology refused")
	}
	for _, unsafe := range []string{
		raw,
		boundary + "7 1 0:7 / /usr/lib rw - tmpfs tmpfs rw\n",
		strings.Replace(boundary, "dedicated/birth/runtime", "other/birth/runtime", 1),
		strings.Replace(boundary, "0:5 /propagate/exact-birth", "0:7 /propagate/exact-birth", 1),
		strings.Replace(boundary, "/propagate/exact-birth", "/propagate/different-birth", 1),
		strings.Replace(boundary, "0:6 / /run/host/unix-export", "0:7 / /run/host/unix-export", 1),
		strings.Replace(boundary, "rw,nosuid,nodev,noexec", "rw,nosuid,nodev", 1),
		boundary + "7 6 0:4 / /run/host/unix-export/socket rw - zfs dedicated/birth/runtime rw\n",
	} {
		if confinedMounts(unsafe, 4, "dedicated/birth/runtime", tunnels) {
			t.Fatal("accepted an unconfined mount or tunnel")
		}
	}
}

func TestNativeTCPListenerRefusesAlternateManagementRoute(t *testing.T) {
	const header = "sl local_address rem_address st tx_queue tr retrnsmt uid timeout inode\n"
	const dns = "0: 0101040A:0035 00000000:0000 0A 0:0 0:0 0 0 0 5\n"
	if !onlyDNSListeners(header+dns, "tcp", "10.4.1.1/24") ||
		onlyDNSListeners(header+dns, "tcp", "10.4.2.1/24") ||
		onlyDNSListeners(header+strings.Replace(dns, ":0035", ":20FB", 1), "tcp", "10.4.1.1/24") ||
		onlyDNSListeners(header+dns, "tcp6", "10.4.1.1/24") {
		t.Fatal("native listener scope failed")
	}
}
