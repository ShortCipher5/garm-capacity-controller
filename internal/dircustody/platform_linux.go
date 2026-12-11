//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedevice"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"golang.org/x/sys/unix"
)

// PlatformBoundaryName names the supported Debian 13 / Linux 6.12 host
// privilege boundary for guarded Incus dir storage custody:
//
//   - Trusted platform: Linux 6.12 kernel, host PID 1 (systemd), and the
//     root-administered commissioning + capacity-dir-custodian service.
//     Unconfined host root outside this declared platform boundary is trusted
//     and explicitly out of scope.
//   - Excluded non-platform actors: the private Incus daemon, container
//     guests, native owner, writer, gateway, GARM, writer restore tooling,
//     and non-platform host services.
//
// Enforcement layers verified continuously from lease through retirement:
//  1. Pinned deny-default BPF_PROG_TYPE_CGROUP_DEVICE filter on the private
//     daemon cgroup allowing zero block devices (all major 7 /dev/loop*
//     denied) and denying /dev/loop-control (char 10:237).
//  2. Enforcing Debian 13 AppArmor LSM profile denying backing-directory and
//     backing-file traversal/opens, /dev/loop*, /dev/loop-control, and host
//     mount/export mutations for the private daemon and confined services.
//  3. Private non-shared mount namespace for the daemon with backing_directory
//     excluded/inaccessible and source_directory private (non-shared), plus
//     capability bounding set dropping CAP_DAC_READ_SEARCH (blocks
//     open_by_handle_at), CAP_SYS_RAWIO, and CAP_SYS_MODULE.
//  4. Exclusive host-side loop-index reservation lock in a root-only 0700
//     state directory bound to boot, allocation digest, and disk sequence.
const PlatformBoundaryName = "debian13-linux612-apparmor-bpf-cgroup-mntns/v1"

// Capability bit positions in Linux CapBnd (/proc/<pid>/status).
const (
	capDACReadSearch = 2  // blocks open_by_handle_at bypass of 0700 dir traversal / O_PATH
	capSysModule     = 16 // blocks loading kernel modules
	capSysRawIO      = 17 // blocks raw block I/O / ioctl bypasses
)

var (
	ErrPlatformBoundary = errors.New("dir storage platform exclusion boundary unverified; keep custody held")
)

// PlatformConfig declares the host-side enforcement artifacts commissioned on
// the Debian 13 / Linux 6.12 host for a single dir allocation.
type PlatformConfig struct {
	Boundary               string                        `json:"boundary"`
	DaemonDevicePin        nativedevice.DirDaemonPinSpec `json:"daemon_device_pin"`
	DaemonAppArmorProfile  string                        `json:"daemon_apparmor_profile"`
	GuestAppArmorPrefix    string                        `json:"guest_apparmor_prefix,omitempty"`
	AppArmorProfilePath    string                        `json:"apparmor_profile_path"`
	AppArmorProfileSHA256  string                        `json:"apparmor_profile_sha256"`
	LoopReservationDir     string                        `json:"loop_reservation_dir"`
	RequireLiveDaemonInGrp bool                          `json:"require_live_daemon_in_cgroup,omitempty"`
}

// PlatformPreflightReport summarizes read-only kernel measurement of the
// platform boundary without taking any lock or performing any mutation.
type PlatformPreflightReport struct {
	Boundary       string   `json:"boundary"`
	Ready          bool     `json:"ready"`
	PolicySHA256   string   `json:"policy_sha256,omitempty"`
	HoldReasons    []string `json:"hold_reasons,omitempty"`
	CheckedPIDs    int      `json:"checked_pids"`
	AppArmorActive bool     `json:"apparmor_active"`
	DevicePinValid bool     `json:"device_pin_valid"`
}

type platformPolicyDocument struct {
	Boundary              string `json:"boundary"`
	AllocationSHA256      string `json:"allocation_sha256"`
	PathsSHA256           string `json:"paths_sha256"`
	LoopIndex             uint32 `json:"loop_index"`
	DiskSequence          uint64 `json:"disk_sequence"`
	DaemonCgroupPath      string `json:"daemon_cgroup_path"`
	DaemonCgroupInode     uint64 `json:"daemon_cgroup_inode"`
	DeviceProgramSHA256   string `json:"device_program_sha256"`
	DaemonAppArmorProfile string `json:"daemon_apparmor_profile"`
	AppArmorProfileSHA256 string `json:"apparmor_profile_sha256"`
}

// ComputePlatformPolicySHA256 binds the platform enforcement configuration to
// the exact allocation, paths, loop index, disk sequence, BPF device program,
// and AppArmor profile digest. This digest must match Enrollment.PolicySHA256.
func ComputePlatformPolicySHA256(cfg PlatformConfig, a nativeidentity.DirAllocation, paths remotedisktelemetry.GuardedDirPaths) (string, error) {
	if !a.Valid() || paths.Digest() == "" || cfg.Boundary != PlatformBoundaryName ||
		!cfg.DaemonDevicePin.Valid() || !validProfileName(cfg.DaemonAppArmorProfile) ||
		!validHash(cfg.AppArmorProfileSHA256) {
		return "", ErrPlatformBoundary
	}
	doc := platformPolicyDocument{
		Boundary:              cfg.Boundary,
		AllocationSHA256:      a.Digest(),
		PathsSHA256:           paths.Digest(),
		LoopIndex:             a.LoopIndex,
		DiskSequence:          a.DiskSequence,
		DaemonCgroupPath:      cfg.DaemonDevicePin.CgroupPath,
		DaemonCgroupInode:     cfg.DaemonDevicePin.CgroupInode,
		DeviceProgramSHA256:   cfg.DaemonDevicePin.ProgramSHA256,
		DaemonAppArmorProfile: cfg.DaemonAppArmorProfile,
		AppArmorProfileSHA256: cfg.AppArmorProfileSHA256,
	}
	return commitment("garm-dir-platform-policy/v1", doc), nil
}

func validProfileName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') &&
			r != '-' && r != '_' && r != '.' && r != '/' && r != ':' {
			return false
		}
	}
	return !strings.Contains(name, "..")
}

// platformProbe abstracts host kernel reads so production always reads real
// /sys and /proc and BPF links while unit tests can verify every failure edge
// without requiring host securityfs/bpffs inside unprivileged test sandboxes.
type platformProbe struct {
	procRoot     string
	sysRoot      string
	verifyDevice func(context.Context, nativedevice.DirDaemonPinSpec) error
}

func defaultPlatformProbe() platformProbe {
	return platformProbe{
		procRoot:     "/proc",
		sysRoot:      "/sys",
		verifyDevice: nativedevice.VerifyDirDaemonFilter,
	}
}

type platformFence interface {
	Verify(context.Context) error
	Close() error
}

// HostPlatform enforces and continuously measures the host storage exclusion
// boundary for one commissioned dir allocation.
type HostPlatform struct {
	cfg        PlatformConfig
	enrollment Enrollment
	probe      platformProbe
	mu         sync.Mutex
	lockFile   *os.File
	closed     bool
}

// NewHostPlatform verifies the host platform enforcement boundary against live
// Linux 6.12 kernel state and acquires the exclusive host-side loop reservation
// lock. Any missing or unverified control fails closed.
func NewHostPlatform(ctx context.Context, cfg PlatformConfig, e Enrollment) (*HostPlatform, error) {
	return newHostPlatform(ctx, cfg, e, defaultPlatformProbe())
}

func newHostPlatform(ctx context.Context, cfg PlatformConfig, e Enrollment, probe platformProbe) (*HostPlatform, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrPlatformBoundary
	}
	policySHA, err := ComputePlatformPolicySHA256(cfg, e.Allocation, e.Paths)
	if err != nil || policySHA != e.PolicySHA256 {
		return nil, ErrPlatformBoundary
	}
	if !filepath.IsAbs(cfg.AppArmorProfilePath) || filepath.Clean(cfg.AppArmorProfilePath) != cfg.AppArmorProfilePath ||
		!filepath.IsAbs(cfg.LoopReservationDir) || filepath.Clean(cfg.LoopReservationDir) != cfg.LoopReservationDir ||
		cfg.LoopReservationDir == "/" {
		return nil, ErrPlatformBoundary
	}
	if err := verifyAppArmorProfileFile(cfg.AppArmorProfilePath, cfg.AppArmorProfileSHA256, cfg.DaemonAppArmorProfile, e.Paths, e.Allocation.DeviceMapper.Present()); err != nil {
		return nil, err
	}
	lockFile, err := acquireLoopReservation(cfg.LoopReservationDir, e.Allocation)
	if err != nil {
		return nil, err
	}
	p := &HostPlatform{
		cfg:        cfg,
		enrollment: e,
		probe:      probe,
		lockFile:   lockFile,
	}
	if err := p.Verify(ctx); err != nil {
		_ = p.Close()
		return nil, err
	}
	return p, nil
}

// Close releases the held loop reservation descriptor on clean service shutdown.
// It never alters mounts, loop devices, or backing files.
func (p *HostPlatform) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	if p.lockFile != nil {
		err := p.lockFile.Close()
		p.lockFile = nil
		return err
	}
	return nil
}

// Verify re-measures all live kernel enforcement invariants:
//   - loop reservation lock still held on same inode
//   - AppArmor LSM active and profile loaded in enforce mode with exact file digest
//   - pinned BPF cgroup device filter active and effective on daemon cgroup
//   - every live process in the private daemon cgroup tree is AppArmor-enforced,
//     isolated in a non-host mount namespace without backing_directory access,
//     with private (non-shared) source_directory propagation and bounded CapBnd.
func (p *HostPlatform) Verify(ctx context.Context) error {
	if p == nil || ctx == nil || ctx.Err() != nil {
		return ErrPlatformBoundary
	}
	p.mu.Lock()
	closed := p.closed
	lf := p.lockFile
	p.mu.Unlock()
	if closed || lf == nil {
		return ErrPlatformBoundary
	}
	var st unix.Stat_t
	if unix.Fstat(int(lf.Fd()), &st) != nil || st.Nlink == 0 {
		return ErrPlatformBoundary
	}
	report := inspectPlatformBoundary(ctx, p.cfg, p.enrollment, p.probe)
	if !report.Ready {
		return ErrPlatformBoundary
	}
	return ctx.Err()
}

// PreflightPlatform performs a strictly read-only inspection of the platform
// exclusion boundary and returns clear hold reasons if any control is missing.
func PreflightPlatform(ctx context.Context, cfg PlatformConfig, e Enrollment) PlatformPreflightReport {
	return inspectPlatformBoundary(ctx, cfg, e, defaultPlatformProbe())
}

func inspectPlatformBoundary(ctx context.Context, cfg PlatformConfig, e Enrollment, probe platformProbe) PlatformPreflightReport {
	report := PlatformPreflightReport{Boundary: cfg.Boundary}
	if ctx == nil || ctx.Err() != nil {
		report.HoldReasons = append(report.HoldReasons, "context_canceled")
		return report
	}
	policySHA, err := ComputePlatformPolicySHA256(cfg, e.Allocation, e.Paths)
	if err != nil {
		report.HoldReasons = append(report.HoldReasons, "invalid_platform_config")
		return report
	}
	report.PolicySHA256 = policySHA
	if policySHA != e.PolicySHA256 {
		report.HoldReasons = append(report.HoldReasons, "exclusion_policy_digest_mismatch")
	}
	if verifyAppArmorProfileFile(cfg.AppArmorProfilePath, cfg.AppArmorProfileSHA256, cfg.DaemonAppArmorProfile, e.Paths, e.Allocation.DeviceMapper.Present()) != nil {
		report.HoldReasons = append(report.HoldReasons, "apparmor_profile_file_unverified")
	}
	if verifyAppArmorActive(probe.sysRoot, cfg.DaemonAppArmorProfile) != nil {
		report.HoldReasons = append(report.HoldReasons, "apparmor_lsm_not_enforcing")
	} else {
		report.AppArmorActive = true
	}
	if probe.verifyDevice == nil || probe.verifyDevice(ctx, cfg.DaemonDevicePin) != nil {
		report.HoldReasons = append(report.HoldReasons, "bpf_cgroup_device_filter_unverified")
	} else {
		report.DevicePinValid = true
	}
	pids, err := collectCgroupPIDs(cfg.DaemonDevicePin.CgroupPath)
	if err != nil {
		report.HoldReasons = append(report.HoldReasons, "daemon_cgroup_unreadable")
	} else {
		if cfg.RequireLiveDaemonInGrp && len(pids) == 0 {
			report.HoldReasons = append(report.HoldReasons, "daemon_cgroup_empty")
		}
		for _, pid := range pids {
			report.CheckedPIDs++
			if err := verifyConfinedDaemonProcess(probe.procRoot, pid, cfg, e); err != nil {
				report.HoldReasons = append(report.HoldReasons, fmt.Sprintf("pid_%d_%s", pid, err.Error()))
			}
		}
	}
	report.Ready = len(report.HoldReasons) == 0
	return report
}

func verifyAppArmorProfileFile(path, wantSHA, profileName string, paths remotedisktelemetry.GuardedDirPaths, dmPresent bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return ErrPlatformBoundary
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return ErrPlatformBoundary
	}
	f := os.NewFile(uintptr(fd), "apparmor-profile")
	defer f.Close()
	var st unix.Stat_t
	const maxProfile = 256 << 10
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o022 != 0 ||
		st.Size <= 0 || st.Size > maxProfile {
		return ErrPlatformBoundary
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxProfile+1))
	if err != nil || int64(len(raw)) != st.Size {
		return ErrPlatformBoundary
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != wantSHA {
		return ErrPlatformBoundary
	}
	text := string(raw)
	// Require explicit profile declaration and mandatory deny rules covering
	// the backing directory (including traversal/O_PATH), loop devices,
	// loop-control, and host mount mutations (plus DM devices when DM-linear
	// custody is enrolled).
	requiredSnippets := []string{
		"profile " + profileName,
		"deny " + paths.BackingDirectory + "/",
		"deny " + paths.BackingDirectory + "/**",
		"deny /dev/loop*",
		"deny /dev/loop-control",
		"deny capability dac_read_search,",
		"deny capability sys_rawio,",
	}
	if dmPresent {
		requiredSnippets = append(requiredSnippets, "deny /dev/mapper/**", "deny /dev/dm-*")
	}
	for _, needle := range requiredSnippets {
		if !strings.Contains(text, needle) {
			return ErrPlatformBoundary
		}
	}
	return nil
}

func verifyAppArmorActive(sysRoot, profileName string) error {
	lsmRaw, err := os.ReadFile(filepath.Join(sysRoot, "kernel/security/lsm"))
	if err != nil {
		return ErrPlatformBoundary
	}
	hasAA := false
	for _, entry := range strings.Split(strings.TrimSpace(string(lsmRaw)), ",") {
		if strings.TrimSpace(entry) == "apparmor" {
			hasAA = true
			break
		}
	}
	if !hasAA {
		return ErrPlatformBoundary
	}
	enabledRaw, err := os.ReadFile(filepath.Join(sysRoot, "module/apparmor/parameters/enabled"))
	if err != nil || strings.TrimSpace(string(enabledRaw)) != "Y" {
		return ErrPlatformBoundary
	}
	profilesRaw, err := os.ReadFile(filepath.Join(sysRoot, "kernel/security/apparmor/profiles"))
	if err != nil {
		return ErrPlatformBoundary
	}
	wantLine := profileName + " (enforce)"
	for _, line := range strings.Split(string(profilesRaw), "\n") {
		if strings.TrimSpace(line) == wantLine {
			return nil
		}
	}
	return ErrPlatformBoundary
}

func collectCgroupPIDs(cgroupPath string) ([]int, error) {
	if !filepath.IsAbs(cgroupPath) || filepath.Clean(cgroupPath) != cgroupPath {
		return nil, ErrPlatformBoundary
	}
	seen := map[int]struct{}{}
	var pids []int
	err := filepath.WalkDir(cgroupPath, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() != "cgroup.procs" {
			return nil
		}
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			return readErr
		}
		for _, field := range strings.Fields(string(raw)) {
			pid, parseErr := strconv.Atoi(field)
			if parseErr != nil || pid <= 0 {
				return ErrPlatformBoundary
			}
			if _, ok := seen[pid]; !ok {
				seen[pid] = struct{}{}
				pids = append(pids, pid)
			}
		}
		return nil
	})
	if err != nil {
		return nil, ErrPlatformBoundary
	}
	return pids, nil
}

func verifyConfinedDaemonProcess(procRoot string, pid int, cfg PlatformConfig, e Enrollment) error {
	pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
	// 1. AppArmor confinement in enforce mode (never unconfined or complain).
	aaRaw, err := os.ReadFile(filepath.Join(pidDir, "attr/apparmor/current"))
	if err != nil {
		return errors.New("apparmor_attr_unreadable")
	}
	aa := strings.TrimSpace(string(aaRaw))
	if !matchesEnforcingProfile(aa, cfg.DaemonAppArmorProfile, cfg.GuestAppArmorPrefix) {
		return errors.New("apparmor_not_enforced")
	}
	// 2. Mount namespace must differ from host mount namespace.
	var mntSt unix.Stat_t
	if unix.Stat(filepath.Join(pidDir, "ns/mnt"), &mntSt) != nil || mntSt.Ino == 0 ||
		mntSt.Ino == e.Allocation.MountNamespaceInode {
		return errors.New("host_mount_namespace_shared")
	}
	// 3. Backing directory must not be mounted/exposed in the daemon mountinfo,
	//    and any visible source directory mount must be private (non-shared).
	miRaw, err := os.ReadFile(filepath.Join(pidDir, "mountinfo"))
	if err != nil {
		return errors.New("mountinfo_unreadable")
	}
	if err := verifyDaemonMountInfo(string(miRaw), e.Paths); err != nil {
		return err
	}
	// 4. Capability bounding set must drop CAP_DAC_READ_SEARCH, CAP_SYS_RAWIO, CAP_SYS_MODULE.
	statusRaw, err := os.ReadFile(filepath.Join(pidDir, "status"))
	if err != nil {
		return errors.New("status_unreadable")
	}
	if err := verifyCapBnd(string(statusRaw)); err != nil {
		return err
	}
	return nil
}

func matchesEnforcingProfile(current, daemonProfile, guestPrefix string) bool {
	if current == daemonProfile+" (enforce)" {
		return true
	}
	if guestPrefix != "" && strings.HasPrefix(current, guestPrefix) && strings.HasSuffix(current, " (enforce)") {
		return true
	}
	return false
}

func verifyDaemonMountInfo(mountInfo string, paths remotedisktelemetry.GuardedDirPaths) error {
	backingDir := filepath.Clean(paths.BackingDirectory)
	sourceDir := filepath.Clean(paths.SourceDirectory)
	backingMasked := false
	for _, line := range strings.Split(mountInfo, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		sep := -1
		for i, f := range fields {
			if f == "-" {
				sep = i
				break
			}
		}
		if sep < 6 || sep+2 >= len(fields) {
			return errors.New("mountinfo_malformed")
		}
		mountPoint := unescapeMountPath(fields[4])
		fsType := fields[sep+1]
		optFields := fields[6:sep]
		isShared := false
		for _, opt := range optFields {
			if strings.HasPrefix(opt, "shared:") || strings.HasPrefix(opt, "master:") {
				isShared = true
			}
		}
		// If backing directory itself is masked by an empty inaccessible tmpfs
		// (as systemd InaccessiblePaths= does), record it; if it is exposed
		// as ext4 or another backing fs, fail immediately.
		if mountPoint == backingDir {
			if fsType == "tmpfs" && !isShared {
				backingMasked = true
			} else {
				return errors.New("backing_directory_exposed")
			}
		} else if strings.HasPrefix(mountPoint, backingDir+"/") {
			return errors.New("backing_submount_exposed")
		}
		// Any mount covering sourceDir must have non-shared (private) propagation.
		if mountPoint == sourceDir && isShared {
			return errors.New("source_mount_shared_propagation")
		}
	}
	// When root "/" is mounted from the same host ext4 filesystem, require an
	// explicit mask over backingDir (or backingDir's parent) so the daemon
	// cannot traverse into backing_directory at all.
	if !backingMasked {
		// Also accept a tmpfs mask on any ancestor of backingDir.
		for dir := filepath.Dir(backingDir); dir != "/" && dir != "."; dir = filepath.Dir(dir) {
			for _, line := range strings.Split(mountInfo, "\n") {
				fields := strings.Fields(line)
				if len(fields) < 10 {
					continue
				}
				sep := -1
				for i, f := range fields {
					if f == "-" {
						sep = i
						break
					}
				}
				if sep >= 6 && sep+1 < len(fields) && unescapeMountPath(fields[4]) == dir && fields[sep+1] == "tmpfs" {
					backingMasked = true
					break
				}
			}
			if backingMasked {
				break
			}
		}
	}
	if !backingMasked {
		return errors.New("backing_directory_not_masked")
	}
	return nil
}

func unescapeMountPath(s string) string {
	return strings.NewReplacer("\\040", " ", "\\011", "\t", "\\012", "\n", "\\134", "\\").Replace(s)
}

func verifyCapBnd(procStatus string) error {
	for _, line := range strings.Split(procStatus, "\n") {
		if !strings.HasPrefix(line, "CapBnd:") {
			continue
		}
		hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapBnd:"))
		val, err := strconv.ParseUint(hexStr, 16, 64)
		if err != nil {
			return errors.New("capbnd_malformed")
		}
		forbidden := uint64(1<<capDACReadSearch) | uint64(1<<capSysModule) | uint64(1<<capSysRawIO)
		if val&forbidden != 0 {
			return errors.New("forbidden_capability_in_bounding_set")
		}
		return nil
	}
	return errors.New("capbnd_missing")
}

type loopReservationRecord struct {
	AllocationSHA256 string `json:"allocation_sha256"`
	BootID           string `json:"boot_id"`
	LoopIndex        uint32 `json:"loop_index"`
	DiskSequence     uint64 `json:"disk_sequence"`
}

func acquireLoopReservation(dir string, a nativeidentity.DirAllocation) (*os.File, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return nil, ErrPlatformBoundary
	}
	dfd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, ErrPlatformBoundary
	}
	defer unix.Close(dfd)
	var dst unix.Stat_t
	if unix.Fstat(dfd, &dst) != nil || dst.Mode != unix.S_IFDIR|0700 || dst.Uid != uint32(os.Geteuid()) {
		return nil, ErrPlatformBoundary
	}
	name := fmt.Sprintf("loop-%d.lock", a.LoopIndex)
	fd, err := unix.Openat2(dfd, name, &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_CREAT | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Mode:    0600,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, ErrPlatformBoundary
	}
	f := os.NewFile(uintptr(fd), name)
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = f.Close()
		return nil, ErrPlatformBoundary
	}
	rec := loopReservationRecord{
		AllocationSHA256: a.Digest(),
		BootID:           a.BootID,
		LoopIndex:        a.LoopIndex,
		DiskSequence:     a.DiskSequence,
	}
	want, err := json.Marshal(rec)
	if err != nil {
		_ = f.Close()
		return nil, ErrPlatformBoundary
	}
	existing, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(existing) > 4096 {
		_ = f.Close()
		return nil, ErrPlatformBoundary
	}
	if len(existing) > 0 {
		if !bytes.Equal(bytes.TrimSpace(existing), want) {
			// Another allocation or generation already reserved this loop index.
			_ = f.Close()
			return nil, ErrPlatformBoundary
		}
		return f, nil
	}
	if _, err := f.Write(want); err != nil || f.Sync() != nil {
		_ = f.Close()
		return nil, ErrPlatformBoundary
	}
	_ = unix.Fsync(dfd)
	return f, nil
}

// ExclusionObserver independently measures a reservation held exclusively by
// the already enrolled custodian. It cannot acquire custody or seed a claim.
type ExclusionObserver struct {
	Config     PlatformConfig
	Enrollment Enrollment
}

func (p ExclusionObserver) Verify(ctx context.Context) error {
	cfg, e := p.Config, p.Enrollment
	if !PreflightPlatform(ctx, cfg, e).Ready {
		return ErrPlatformBoundary
	}
	a := e.Allocation
	path := filepath.Join(cfg.LoopReservationDir, fmt.Sprintf("loop-%d.lock", a.LoopIndex))
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return ErrPlatformBoundary
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Nlink != 1 {
		return ErrPlatformBoundary
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	want := canonical(loopReservationRecord{AllocationSHA256: a.Digest(), BootID: a.BootID, LoopIndex: a.LoopIndex, DiskSequence: a.DiskSequence})
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), want) {
		return ErrPlatformBoundary
	}
	// A successful nonblocking lock means no custodian owns it.
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		return ErrPlatformBoundary
	}
	return nil
}
func (ExclusionObserver) Close() error { return nil }
