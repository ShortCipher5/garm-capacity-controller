//go:build linux

package remotedisktelemetry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"golang.org/x/sys/unix"
)

// TestHostedIncusPoolDirectoryCustody runs only in the native Incus 7.0.2
// experimental workflow, in the actual fixture daemon's mount namespace. The
// shell independently created and verified both ext4 volumes, the exact Incus
// API pool source, and a working container with that expanded root device.
// Direct mode also reads the real daemon-owned Unix socket and exercises the
// real mTLS sender/reader composition. The fixture's allocation is not proof of
// a loaded GARM provider route or permission to enable the installed command.
func TestHostedIncusPoolDirectoryCustody(t *testing.T) {
	ticket := os.Getenv("GCC_HOSTED_INCUS_DISK_FIXTURE")
	if ticket == "" {
		t.Skip("explicit disposable Incus 7.0.2 fixture was not provisioned")
	}
	if os.Geteuid() != 0 || os.Getenv("GITHUB_ACTIONS") != "true" ||
		os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		!regexp.MustCompile(`^[0-9]+/[0-9]+$`).MatchString(ticket) {
		t.Fatal("test would not be scoped to a disposable GitHub-hosted runner")
	}
	pool := os.Getenv("GCC_HOSTED_INCUS_POOL")
	source := os.Getenv("GCC_HOSTED_INCUS_POOL_SOURCE")
	replacement := os.Getenv("GCC_HOSTED_INCUS_OTHER_EXT4")
	pin := os.Getenv("GCC_HOSTED_INCUS_CERT_FP")
	if !regexp.MustCompile(`^gcc-disk-pool-[a-z0-9]{8}$`).MatchString(pool) ||
		!filepath.IsAbs(source) || filepath.Clean(source) != source ||
		filepath.Base(source) != "runner-pool" || filepath.Base(filepath.Dir(source)) != "external" ||
		!filepath.IsAbs(replacement) || filepath.Clean(replacement) != replacement ||
		replacement != filepath.Join(filepath.Dir(filepath.Dir(source)), "replacement") ||
		!strings.HasPrefix(filepath.Base(filepath.Dir(replacement)), "gcc-incus-disk.") ||
		!regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(pin) {
		t.Fatal("test would not be scoped to its exact owned paths")
	}
	const daemonRoot = "/var/lib/incus"
	canonical := filepath.Join(daemonRoot, "storage-pools", pool)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	fd, err := unix.Open(canonical, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	dir := os.NewFile(uintptr(fd), "disposable-incus-daemon-pool")
	defer dir.Close()

	var within unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW,
		unix.STATX_INO|unix.STATX_MNT_ID_UNIQUE, &within); err != nil || within.Mask&unix.STATX_MNT_ID_UNIQUE == 0 {
		t.Fatalf("kernel must expose a unique mount ID: %v", err)
	}
	var alias, configured, unrelated, hostRoot unix.Stat_t
	for path, target := range map[string]*unix.Stat_t{canonical: &alias, source: &configured, replacement: &unrelated, "/": &hostRoot} {
		if err := unix.Stat(path, target); err != nil {
			t.Fatal(err)
		}
	}
	if alias.Ino != configured.Ino || alias.Dev != configured.Dev || alias.Dev == unrelated.Dev ||
		alias.Dev == hostRoot.Dev || within.Ino != alias.Ino {
		t.Fatal("real alias did not resolve to the external dir-pool's own device and inode")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	var namespace unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/mnt", &namespace); err != nil {
		t.Fatal(err)
	}
	independentNamespace := os.Getenv("GCC_HOSTED_INCUS_MOUNT_NS")
	if namespace.Ino == 0 || strconv.FormatUint(namespace.Ino, 10) != independentNamespace {
		t.Fatal("fixture did not enter the live daemon's independently checked mount namespace")
	}
	expires := time.Now().UTC().Add(60 * time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), expires)
	defer cancel()
	review := localReview{scope: hostinventory.DirFilesystemScope{
		HostFingerprint: pin, StoragePool: pool, BootID: strings.TrimSuffix(string(boot), "\n"),
		MountNamespace: namespace.Ino, MountID: within.Mnt_id, DeviceMajor: within.Dev_major, DeviceMinor: within.Dev_minor,
	}, inode: alias.Ino, until: expires, serverKey: sha256.Sum256([]byte("fixture-server")),
		clientKey: sha256.Sum256([]byte("fixture-client"))}
	var direct *localIncusDirectoryCustody
	var bindFresh func() *localIncusDirectoryCustody
	var changeAllocation func(context.Context, string) error
	const wrongPool = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	var observedPool string
	switch os.Getenv("GCC_HOSTED_INCUS_DAEMON_MODE") {
	case "packaged":
		testHostedPackagedIncusWriter(t, ctx, review, dir, daemonRoot, source)
	case "direct":
		digest, err := hex.DecodeString(os.Getenv("GCC_HOSTED_INCUS_DAEMON_SHA"))
		if err != nil || len(digest) != 32 {
			t.Fatal("missing independently obtained exact package executable hash")
		}
		var hash [32]byte
		copy(hash[:], digest)
		wrongHash := hash
		wrongHash[0] ^= 1
		if unverified, err := pinLocalIncusDaemon(ctx, daemonRoot, wrongHash); err == nil || unverified != nil {
			if unverified != nil {
				unverified.close()
			}
			t.Fatal("accepted the wrong reviewed daemon executable")
		}
		daemon, err := pinLocalIncusDaemon(ctx, daemonRoot, hash)
		if err != nil {
			t.Fatalf("authenticate real direct Incus Unix socket: %v", err)
		}
		defer daemon.close()
		subject := incusRouteSubject{
			project: os.Getenv("GCC_HOSTED_INCUS_PROJECT"), instance: os.Getenv("GCC_HOSTED_INCUS_GUEST"),
			controller: os.Getenv("GCC_HOSTED_INCUS_CONTROLLER"), garmPool: os.Getenv("GCC_HOSTED_INCUS_GARM_POOL"),
		}
		if !subject.valid() || subject.project != strings.Replace(pool, "-pool-", "-project-", 1) ||
			subject.instance != strings.Replace(pool, "-pool-", "-guest-", 1) || subject.garmPool != "22222222-2222-4222-8222-222222222222" {
			t.Fatal("test would not be scoped to its sole disposable guest")
		}
		if actual, ok := daemon.liveDirRoute(ctx, subject, pool); !ok || actual != source {
			t.Fatal("authenticated live Incus route did not identify its expected pool source")
		}
		wrongRoute := subject
		wrongRoute.garmPool = wrongPool
		if _, ok := daemon.liveDirRoute(ctx, wrongRoute, pool); ok {
			t.Fatal("accepted the wrong GARM pool label in the real daemon")
		}
		observedPool = subject.garmPool
		// This explicitly changes a live fact of the sole disposable
		// Incus allocation. A bad expected value alone does not exercise
		// revocation of a previously good deployed lease.
		changeAllocation = func(c context.Context, value string) error {
			if value != subject.garmPool && value != wrongPool {
				return ErrLocalDaemonCustody
			}
			cmd := exec.CommandContext(c, "incus", "config", "set", subject.instance, "user.runner-pool-id="+value, "--project", subject.project)
			if err := cmd.Run(); err != nil {
				return err
			}
			expected := subject
			expected.garmPool = value
			if actual, ok := daemon.liveDirRoute(c, expected, pool); !ok || actual != source {
				return ErrLocalDaemonCustody
			}
			return nil
		}
		bindFresh = func() *localIncusDirectoryCustody {
			c, ok := bindLocalIncusDirectory(ctx, daemon, subject, review, daemonRoot, dir)
			if !ok {
				t.Fatal("failed to bind real Incus process and canonical directory evidence")
			}
			return c
		}
		direct = bindFresh()
		testCustodyAcrossProcess(t, review, true)
	default:
		t.Fatal("missing exact hosted fixture daemon mode")
	}
	assertCustody := func(want bool) {
		t.Helper()
		if got := currentIncusPoolDirectory(ctx, dir, review, daemonRoot, source); got != want {
			t.Fatalf("actual Incus pool directory custody=%v, want %v", got, want)
		}
		if direct != nil {
			if got := direct.current(ctx); got != want {
				t.Fatalf("actual direct daemon and pool custody=%v, want %v", got, want)
			}
		}
	}
	assertCustody(true)
	var assertSender func(bool)
	if direct != nil {
		assertSender = hostedIncusSenderRoundTrip(t, ctx, review, dir, direct)
		assertSender(true)
		changed := true
		defer func() {
			if changed {
				cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
				defer stop()
				if e := changeAllocation(cleanup, observedPool); e != nil {
					t.Errorf("restore the sole disposable allocation route: %v", e)
				}
			}
		}()
		if e := changeAllocation(ctx, wrongPool); e != nil {
			t.Fatalf("change exact disposable Incus allocation route: %v", e)
		}
		if !currentIncusPoolDirectory(ctx, dir, review, daemonRoot, source) {
			t.Fatal("allocation-route test accidentally changed the physical mount")
		}
		assertSender(false)
		if direct.current(ctx) {
			t.Fatal("changed actual allocation evidence did not withdraw daemon custody")
		}
		if e := changeAllocation(ctx, observedPool); e != nil {
			t.Fatalf("restore exact disposable Incus allocation route: %v", e)
		}
		changed = false
		assertSender(false) // restoring the old label must not revive the lease
		direct = bindFresh()
		assertSender = hostedIncusSenderRoundTrip(t, ctx, review, dir, direct)
		assertSender(true)
	}
	root, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if currentIncusPoolDirectory(ctx, root, review, daemonRoot, source) {
		t.Fatal("host root was mistaken for the external dir-pool")
	}

	// Shadow the live canonical alias with another ext4 filesystem. The old
	// descriptor remains readable, so successful statfs alone is not custody.
	if err := unix.Mount(replacement, canonical, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	overlaid := true
	defer func() {
		if overlaid {
			if err := unix.Unmount(canonical, 0); err != nil {
				t.Errorf("remove disposable overlay: %v", err)
			}
		}
	}()
	var visible unix.Stat_t
	if err := unix.Stat(canonical, &visible); err != nil || visible.Dev != unrelated.Dev {
		t.Fatalf("replacement fixture didn't replace the visible mount: %v", err)
	}
	var stillReadable unix.Statfs_t
	if err := unix.Fstatfs(fd, &stillReadable); err != nil || stillReadable.Type != unix.EXT4_SUPER_MAGIC {
		t.Fatalf("original held descriptor did not survive shadowing: %v", err)
	}
	if assertSender != nil {
		assertSender(false)
	}
	assertCustody(false)
	if err := unix.Unmount(canonical, 0); err != nil {
		t.Fatal(err)
	}
	overlaid = false
	if direct != nil {
		if direct.current(ctx) {
			t.Fatal("restoring an alias revived a revoked Incus binding")
		}
		if assertSender != nil {
			assertSender(false) // restoring an alias cannot revive a revoked lease
		}
		direct = bindFresh()
		if assertSender != nil {
			assertSender = hostedIncusSenderRoundTrip(t, ctx, review, dir, direct)
			assertSender(true) // a new exact reviewed lease is a separate operation
		}
	}
	assertCustody(true)

	// Detach the original alias and restore it with a new bind of the same
	// configured directory. Even though device and inode are the same after
	// restoration, the old held lease must still be rejected.
	if err := unix.Unmount(canonical, unix.MNT_DETACH); err != nil {
		t.Fatal(err)
	}
	restored := false
	defer func() {
		if !restored {
			if err := unix.Mount(source, canonical, "", unix.MS_BIND, ""); err != nil {
				t.Errorf("restore exact disposable alias for cleanup: %v", err)
			}
		}
	}()
	if assertSender != nil {
		assertSender(false)
	}
	assertCustody(false)
	if err := unix.Mount(source, canonical, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	restored = true
	if err := unix.Stat(canonical, &visible); err != nil || visible.Ino != alias.Ino || visible.Dev != alias.Dev {
		t.Fatalf("restored fixture does not refer to the same underlying pool: %v", err)
	}
	assertCustody(false)

	newFD, err := unix.Open(canonical, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	target := os.NewFile(uintptr(newFD), "replacement-incus-daemon-pool")
	defer target.Close()
	var fresh unix.Statx_t
	err = unix.Statx(newFD, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_INO|unix.STATX_MNT_ID_UNIQUE, &fresh)
	if err != nil || fresh.Mask&unix.STATX_MNT_ID_UNIQUE == 0 || fresh.Mnt_id == within.Mnt_id {
		t.Fatalf("mount restoration unexpectedly reused original unique identity: %v", err)
	}
	if currentIncusPoolDirectory(ctx, target, review, daemonRoot, source) {
		t.Fatal("a replacement mount was accepted under the old review")
	}
	if ctx.Err() != nil {
		t.Fatal("fixture became stale before testing mount loss")
	}
}
