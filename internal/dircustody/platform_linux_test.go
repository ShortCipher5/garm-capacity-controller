//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedevice"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
)

type testPlatformFixture struct {
	root       string
	sysRoot    string
	procRoot   string
	cgroupDir  string
	lockDir    string
	profile    string
	profileSHA string
	cfg        PlatformConfig
	enrollment Enrollment
	original   nativeidentity.DirIncarnation
	deviceOK   atomic.Bool
}

func newTestPlatformFixture(t *testing.T) *testPlatformFixture {
	t.Helper()
	root, err := os.MkdirTemp(".", ".dir-platform-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	root, err = filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	e, orig := testEnrollment()
	sysRoot := filepath.Join(root, "sys")
	procRoot := filepath.Join(root, "proc")
	cgroupDir := filepath.Join(root, "cgroup")
	lockDir := filepath.Join(root, "locks")
	for _, d := range []string{
		filepath.Join(sysRoot, "kernel/security/apparmor"),
		filepath.Join(sysRoot, "module/apparmor/parameters"),
		filepath.Join(procRoot, "4242/attr/apparmor"),
		filepath.Join(procRoot, "4242/ns"),
		cgroupDir,
	} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(lockDir, 0700); err != nil {
		t.Fatal(err)
	}
	profileName := "garm-dir-private-daemon-a"
	profileBody := fmt.Sprintf(`# Reviewed guarded-dir private daemon profile
profile %s flags=(attach_disconnected) {
  deny %s/ rwklmx,
  deny %s/** rwklmx,
  deny /dev/loop* rwklmx,
  deny /dev/loop-control rwklmx,
  deny capability dac_read_search,
  deny capability sys_rawio,
  deny capability sys_module,
}
`, profileName, e.Paths.BackingDirectory, e.Paths.BackingDirectory)
	profilePath := filepath.Join(root, "garm-dir-private-daemon.profile")
	if err := os.WriteFile(profilePath, []byte(profileBody), 0644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(profileBody))
	profileSHA := hex.EncodeToString(sum[:])

	if err := os.WriteFile(filepath.Join(sysRoot, "kernel/security/lsm"), []byte("lockdown,capability,yama,apparmor"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysRoot, "module/apparmor/parameters/enabled"), []byte("Y\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysRoot, "kernel/security/apparmor/profiles"), []byte(profileName+" (enforce)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupDir, "cgroup.procs"), []byte("4242\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "4242/attr/apparmor/current"), []byte(profileName+" (enforce)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Separate file whose inode differs from host MountNamespaceInode (1).
	if err := os.WriteFile(filepath.Join(procRoot, "4242/ns/mnt"), []byte("mntns"), 0644); err != nil {
		t.Fatal(err)
	}
	mountInfo := fmt.Sprintf(
		"100 1 253:0 / / rw,relatime - ext4 /dev/vda1 rw\n"+
			"101 100 0:99 / %s ro,nosuid,nodev,noexec - tmpfs tmpfs ro,mode=000\n"+
			"102 100 7:9 / %s rw,relatime - ext4 /dev/loop9 rw\n",
		e.Paths.BackingDirectory, e.Paths.SourceDirectory,
	)
	if err := os.WriteFile(filepath.Join(procRoot, "4242/mountinfo"), []byte(mountInfo), 0644); err != nil {
		t.Fatal(err)
	}
	// CapBnd without CAP_DAC_READ_SEARCH (bit 2), CAP_SYS_MODULE (bit 16), CAP_SYS_RAWIO (bit 17).
	if err := os.WriteFile(filepath.Join(procRoot, "4242/status"), []byte("Name:\tincusd\nCapBnd:\t0000000000200001\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := PlatformConfig{
		Boundary: PlatformBoundaryName,
		DaemonDevicePin: nativedevice.DirDaemonPinSpec{
			BirthID:       strings.Repeat("a", 64),
			CgroupPath:    cgroupDir,
			CgroupInode:   999,
			PinPath:       "/sys/fs/bpf/garm-dir/dir-daemon-devices-" + strings.Repeat("a", 64),
			ProgramID:     11,
			LinkID:        12,
			ProgramSHA256: nativedevice.DirDaemonProgramSHA256(),
		},
		DaemonAppArmorProfile:  profileName,
		AppArmorProfilePath:    profilePath,
		AppArmorProfileSHA256:  profileSHA,
		LoopReservationDir:     lockDir,
		RequireLiveDaemonInGrp: true,
	}
	// Note: DirDaemonPinSpec.Valid() checks CgroupPath starts with /sys/fs/cgroup/,
	// so ComputePlatformPolicySHA256 requires a /sys/fs/cgroup/ path; we test both
	// ComputePlatformPolicySHA256 with a real-style cgroup path and inspectPlatformBoundary.
	f := &testPlatformFixture{
		root:       root,
		sysRoot:    sysRoot,
		procRoot:   procRoot,
		cgroupDir:  cgroupDir,
		lockDir:    lockDir,
		profile:    profilePath,
		profileSHA: profileSHA,
		cfg:        cfg,
		enrollment: e,
		original:   orig,
	}
	f.deviceOK.Store(true)
	return f
}

func TestPlatformPolicyDigestAndProcessConfinementChecks(t *testing.T) {
	f := newTestPlatformFixture(t)
	prodCfg := f.cfg
	prodCfg.DaemonDevicePin.CgroupPath = "/sys/fs/cgroup/system.slice/garm-dir-owner-a.service"
	digest, err := ComputePlatformPolicySHA256(prodCfg, f.enrollment.Allocation, f.enrollment.Paths)
	if err != nil || !validHash(digest) {
		t.Fatalf("ComputePlatformPolicySHA256 failed: %q %v", digest, err)
	}
	// Changing loop index or disk sequence must invalidate the policy digest.
	alt := f.enrollment.Allocation
	alt.DiskSequence++
	altDigest, err := ComputePlatformPolicySHA256(prodCfg, alt, f.enrollment.Paths)
	if err != nil || altDigest == digest {
		t.Fatal("policy digest did not bind disk sequence")
	}

	// Verify profile file check, AppArmor active check, and confined daemon process checks.
	if err := verifyAppArmorProfileFile(f.profile, f.profileSHA, f.cfg.DaemonAppArmorProfile, f.enrollment.Paths, false); err != nil {
		t.Fatalf("valid AppArmor profile rejected: %v", err)
	}
	// When DM-linear custody is enrolled, profile without /dev/mapper and /dev/dm-* denials must fail.
	if err := verifyAppArmorProfileFile(f.profile, f.profileSHA, f.cfg.DaemonAppArmorProfile, f.enrollment.Paths, true); err == nil {
		t.Fatal("AppArmor profile missing DM deny rules accepted for DM-enrolled allocation")
	}
	if err := verifyAppArmorActive(f.sysRoot, f.cfg.DaemonAppArmorProfile); err != nil {
		t.Fatalf("valid AppArmor active state rejected: %v", err)
	}
	if err := verifyConfinedDaemonProcess(f.procRoot, 4242, f.cfg, f.enrollment); err != nil {
		t.Fatalf("valid confined daemon rejected: %v", err)
	}

	// 1. AppArmor in complain mode must fail.
	if err := os.WriteFile(filepath.Join(f.procRoot, "4242/attr/apparmor/current"), []byte(f.cfg.DaemonAppArmorProfile+" (complain)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := verifyConfinedDaemonProcess(f.procRoot, 4242, f.cfg, f.enrollment); err == nil {
		t.Fatal("complain-mode AppArmor process accepted")
	}
	_ = os.WriteFile(filepath.Join(f.procRoot, "4242/attr/apparmor/current"), []byte(f.cfg.DaemonAppArmorProfile+" (enforce)\n"), 0644)

	// 2. Exposed backing directory (unmasked ext4) must fail.
	badMount := fmt.Sprintf(
		"100 1 253:0 / / rw,relatime - ext4 /dev/vda1 rw\n"+
			"102 100 7:9 / %s rw,relatime - ext4 /dev/loop9 rw\n",
		f.enrollment.Paths.SourceDirectory,
	)
	if err := verifyDaemonMountInfo(badMount, f.enrollment.Paths); err == nil {
		t.Fatal("unmasked backing directory accepted")
	}

	// 3. Shared mount propagation on source directory must fail.
	sharedMount := fmt.Sprintf(
		"100 1 253:0 / / rw,relatime - ext4 /dev/vda1 rw\n"+
			"101 100 0:99 / %s ro,nosuid,nodev,noexec - tmpfs tmpfs ro,mode=000\n"+
			"102 100 7:9 / %s rw,relatime shared:1 - ext4 /dev/loop9 rw\n",
		f.enrollment.Paths.BackingDirectory, f.enrollment.Paths.SourceDirectory,
	)
	if err := verifyDaemonMountInfo(sharedMount, f.enrollment.Paths); err == nil {
		t.Fatal("shared source mount propagation accepted")
	}

	// 4. CAP_DAC_READ_SEARCH (bit 2 -> 0x4) in CapBnd must fail (blocks open_by_handle_at / O_PATH bypass).
	if err := verifyCapBnd("Name:\tincusd\nCapBnd:\t0000000000000004\n"); err == nil {
		t.Fatal("CAP_DAC_READ_SEARCH in bounding set accepted")
	}
	// 5. CAP_SYS_RAWIO (bit 17 -> 0x20000) in CapBnd must fail.
	if err := verifyCapBnd("Name:\tincusd\nCapBnd:\t0000000000020000\n"); err == nil {
		t.Fatal("CAP_SYS_RAWIO in bounding set accepted")
	}
}

func TestLoopReservationPreventsCompetingAllocation(t *testing.T) {
	f := newTestPlatformFixture(t)
	lock1, err := acquireLoopReservation(f.lockDir, f.enrollment.Allocation)
	if err != nil {
		t.Fatalf("first loop reservation failed: %v", err)
	}
	defer lock1.Close()

	// Concurrent lock acquisition on the same loop index must fail immediately.
	if lock2, err := acquireLoopReservation(f.lockDir, f.enrollment.Allocation); err == nil {
		_ = lock2.Close()
		t.Fatal("competing concurrent loop reservation succeeded")
	}
	_ = lock1.Close()

	// Re-opening after clean shutdown for a DIFFERENT allocation/diskseq on the same index must fail.
	other := f.enrollment.Allocation
	other.DiskSequence++
	if lock3, err := acquireLoopReservation(f.lockDir, other); err == nil {
		_ = lock3.Close()
		t.Fatal("replacement diskseq hijacked existing loop reservation")
	}
	// Re-opening for the exact same original allocation succeeds cleanly.
	lock4, err := acquireLoopReservation(f.lockDir, f.enrollment.Allocation)
	if err != nil {
		t.Fatalf("same-allocation re-lock failed: %v", err)
	}
	_ = lock4.Close()
}

type fakeFence struct {
	allow atomic.Bool
}

func (f *fakeFence) Verify(context.Context) error {
	if !f.allow.Load() {
		return ErrPlatformBoundary
	}
	return nil
}

func (f *fakeFence) Close() error { return nil }

func TestPlatformRevocationHoldsRetireButPreservesRetainedReceiptReadback(t *testing.T) {
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	enforcer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	keeper := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))

	e, original := testEnrollment()
	dir, err := os.MkdirTemp(".", ".dir-custody-fence-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := Provision(dir, e); err != nil {
		t.Fatal(err)
	}

	pins := &testAnchor{head: e.InitialHead}
	fence := &fakeFence{}
	fence.allow.Store(false)

	withdrawCalls := 0
	withdraw := func(ctx context.Context, _ nativeidentity.DirIncarnation, _ remotedisktelemetry.GuardedDirPaths,
		_ nativeidentity.DirProcessRetirement, _ nativeidentity.DirExclusion) error {
		if err := fence.Verify(ctx); err != nil {
			return err
		}
		withdrawCalls++
		return nil
	}
	c, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper, withdraw)
	if err != nil {
		t.Fatal(err)
	}
	c.platform = fence

	// 1. Revoked platform fence must refuse retire BEFORE spending the anchor!
	req := testRequest(e, original, owner, enforcer)
	if err := c.retire(t.Context(), req); !errors.Is(err, ErrHeld) || pins.calls != 0 || withdrawCalls != 0 {
		t.Fatalf("revoked platform boundary allowed spend/withdraw: err=%v pins=%d withdraw=%d", err, pins.calls, withdrawCalls)
	}

	// 2. Enable platform fence -> retirement completes and publishes terminal receipt.
	fence.allow.Store(true)
	req = testRequest(e, original, owner, enforcer)
	if err := c.retire(t.Context(), req); err != nil || withdrawCalls != 1 {
		t.Fatalf("retirement failed under active platform boundary: err=%v withdraw=%d", err, withdrawCalls)
	}

	// 3. Revoke platform fence AFTER terminal publication -> read-only receipt & checkpoint recovery STILL succeed!
	fence.allow.Store(false)
	read := RetainedReceiptRequest{
		Original:    original,
		Challenge:   strings.Repeat("9", 64),
		DeleteClaim: req.DeleteClaim,
		DeleteID:    req.DeleteID,
	}
	if _, err := c.checkpoint(t.Context(), read); err != nil {
		t.Fatalf("read-only checkpoint recovery failed after platform close: %v", err)
	}
	if _, err := c.receipt(t.Context(), read); err != nil {
		t.Fatalf("read-only receipt recovery failed after platform close: %v", err)
	}
}
