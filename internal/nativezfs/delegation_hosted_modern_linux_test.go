//go:build linux

package nativezfs

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestHostedModernDelegation(t *testing.T) {
	if os.Getenv("GCC_HOSTED_MODERN_ZFS") != "true" {
		t.Skip("requires disposable modern OpenZFS fixture")
	}
	dir, pool := os.Getenv("GCC_MODERN_ZFS_ARTIFACTS"), os.Getenv("GCC_MODERN_ZFS_POOL")
	if os.Geteuid() != 0 || !strings.HasPrefix(dir, "/var/lib/gcc-zfs-artifact.") ||
		len(dir) != len("/var/lib/gcc-zfs-artifact.")+8 || securePath(dir, true) != nil ||
		!strings.HasPrefix(pool, "gccartifact-") || len(pool) != len("gccartifact-")+8 || !dataset(pool+"/test-parent") {
		t.Fatal("invalid disposable fixture")
	}
	root := pool + "/test-parent"
	const id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const mapped = 2200000
	delegated := root + "/domain-" + id
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	sum := func(path string) string {
		t.Helper()
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return fmt.Sprintf("%x", sha256.Sum256(b))
	}
	cfg := Configuration{Binary: filepath.Join(dir, "zfs"), Helper: filepath.Join(dir, "zfs-exec"),
		RootDataset: root, Registry: filepath.Join(dir, "delegation-registry"), QuotaBytes: 64 << 20}
	cfg.BinarySHA256, cfg.HelperSHA256 = sum(cfg.Binary), sum(cfg.Helper)
	binary, e := openBinary(cfg.Binary, cfg.BinarySHA256)
	if e != nil {
		t.Fatal(e)
	}
	defer binary.Close()
	helper, e := openBinary(cfg.Helper, cfg.HelperSHA256)
	if e != nil {
		t.Fatal(e)
	}
	defer helper.Close()
	cmd := systemCommands{binary, helper}
	host, e := os.Open("/proc/self/ns/user")
	if e != nil {
		t.Fatal(e)
	}
	defer host.Close()
	version, e := cmd.run(ctx, []string{"version"}, host)
	if e != nil || string(version) != "zfs-2.2.2-0ubuntu9.5\nzfs-kmod-2.4.1-1ubuntu5.1\n" || supportedVersion(version) {
		t.Fatal("wrong experimental version tuple or unexpected production authorization", e)
	}
	info, e := read(ctx, cmd, root, host)
	if e != nil || !number(info["guid"]) {
		t.Fatal("read isolated delegation parent", e)
	}
	cfg.RootGUID = info["guid"]
	if e = os.Mkdir(cfg.Registry, 0700); e != nil {
		t.Fatal(e)
	}
	mountDir, e := os.MkdirTemp("/tmp", "gcc-zfs-delegation.")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(mountDir)
	if e = os.Chown(mountDir, mapped, mapped); e != nil {
		t.Fatal(e)
	}
	// Stub is real mapped namespace root. It waits for its held name-space
	// descriptor and exact properties to be established by the host test.
	const guest = `
set -eu
test "$(id -u):$(id -g)" = 0:0
printf '%s\n' READY
read -r marker expected
test "$marker" = VERIFY
echo 'stage: mapped credential fields and actual /dev/zfs open' >&2
awk '/^(Uid|Gid):/ {
  print; if (NF != 5 || $2 != 0 || $3 != 0 || $4 != 0 || $5 != 0) bad=1; seen++
} END { exit (bad || seen != 2) }' "/proc/$$/status" >&2
stat -c 'child device uid=%u gid=%g mode=%a' /dev/zfs >&2
python3 - <<'PY_DEVICE'
import os
try:
    fd = os.open("/dev/zfs", os.O_RDWR | os.O_EXCL | os.O_CLOEXEC)
except OSError as exc:
    raise SystemExit(f"UNQUALIFIED [device open]: /dev/zfs O_RDWR errno={exc.errno} {exc.strerror}")
os.close(fd)
PY_DEVICE
echo 'stage: verify undelegated parent is hidden' >&2
if /usr/sbin/zfs get -H -p -o value guid "$1" >/dev/null 2>&1; then
  echo 'undelegated parent visible from mapped namespace' >&2; exit 1
fi
echo 'stage: delegated dataset quota/GUID queries' >&2
test "$(/usr/sbin/zfs get -H -p -o value quota "$2")" = 67108864
test "$(/usr/sbin/zfs get -H -p -o value guid "$2/runtime")" = "$expected"
echo 'stage: delegated runtime mount via same syscall as capsule stage' >&2
python3 - "$2/runtime" "$3" <<'PY_MOUNT'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
mount_flags = 2 | 4  # MS_NOSUID | MS_NODEV, as in RunStage
rc = libc.mount(os.fsencode(sys.argv[1]), os.fsencode(sys.argv[2]), b"zfs", ctypes.c_ulong(mount_flags), None)
if rc != 0:
    errno = ctypes.get_errno()
    raise SystemExit(f"UNQUALIFIED [mount syscall]: errno={errno} {os.strerror(errno)}")
PY_MOUNT
trap 'umount "$3"' EXIT
test "$(stat -c %u:%g:%a "$3")" = 0:0:700
printf '%s\n' readback-ok > "$3/private-test-cookie"
test "$(cat "$3/private-test-cookie")" = readback-ok
rm "$3/private-test-cookie"
echo 'stage: ordinary delegated unmount' >&2
umount "$3"
trap - EXIT
test ! -e "$3/private-test-cookie"
printf '%s\n' 'PASS mapped namespace runtime readback and unmount'
`
	child := exec.CommandContext(ctx, "/bin/sh", "-c", guest, "mapped-zfs-test", root, delegated, mountDir)
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: mapped, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: mapped, Size: 1}},
		Credential:  &syscall.Credential{Uid: 0, Gid: 0, NoSetGroups: true}}
	in, e := child.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	out, e := child.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	child.Stderr = os.Stderr
	if e = child.Start(); e != nil {
		t.Fatalf("UNQUALIFIED: hosted kernel could not create mapped user + mount namespace: %v", e)
	}
	waited := false
	defer func() {
		if !waited {
			child.Process.Kill()
			child.Wait()
		}
	}()
	scan := bufio.NewScanner(out)
	if !scan.Scan() || scan.Text() != "READY" {
		t.Fatal("mapped namespace not ready", scan.Err())
	}
	ns, e := os.Open("/proc/" + strconv.Itoa(child.Process.Pid) + "/ns/user")
	if e != nil {
		t.Fatal(e)
	}
	defer ns.Close()
	var nst, hostst unix.Stat_t
	if unix.Fstat(int(ns.Fd()), &nst) != nil || unix.Fstat(int(host.Fd()), &hostst) != nil || nst.Ino == hostst.Ino {
		t.Fatal("delegation must target a different held user namespace")
	}
	if e = child.Process.Signal(unix.SIGSTOP); e != nil {
		t.Fatal(e)
	}
	var state unix.WaitStatus
	if _, e = unix.Wait4(child.Process.Pid, &state, unix.WUNTRACED, nil); e != nil || !state.Stopped() || state.StopSignal() != unix.SIGSTOP {
		t.Fatal("mapped user namespace did not stop", e)
	}
	t.Log("Pinned helper and measured version verified; actual mapped child paused")
	var dev unix.Stat_t
	if unix.Lstat("/dev/zfs", &dev) != nil || dev.Mode&unix.S_IFMT != unix.S_IFCHR {
		t.Fatal("host ZFS character device missing")
	}
	t.Logf("host /dev/zfs ownership uid=%d gid=%d mode=%03o (read only, unchanged)", dev.Uid, dev.Gid, dev.Mode&0777)
	journal := fileJournal{directory: filepath.Join(cfg.Registry, id), id: id}
	r, e := provision(ctx, cfg, id, nst.Ino, ns, cmd, journal, mapped, mapped,
		func(r Record) error { return initializeRuntime(ctx, r, journal.directory, ns, cmd) })
	if e != nil {
		t.Fatal("actual paused namespace ZFS delegation was not qualified", e)
	}
	t.Log("Host native provisioning and exact user namespace delegation completed")
	if e = journal.complete(r); e != nil {
		t.Fatal(e)
	}
	if e = child.Process.Signal(unix.SIGCONT); e != nil {
		t.Fatal(e)
	}
	if _, e = fmt.Fprintln(in, "VERIFY", r.RuntimeGUID); e != nil {
		t.Fatal(e)
	}
	in.Close()
	success := scan.Scan() && scan.Text() == "PASS mapped namespace runtime readback and unmount"
	e = child.Wait()
	waited = true
	if e != nil || !success {
		t.Fatal("delegated runtime mount/readback/ordinary unmount was not qualified", e)
	}
	if o, e := read(ctx, cmd, root, host); e != nil || o["guid"] != cfg.RootGUID || o["zoned"] != "off" {
		t.Fatal("host root changed", e)
	}
	t.Log("Paused ZFS delegation and mapped runtime mount/readback/unmount matched; production allowlist unchanged")
}
