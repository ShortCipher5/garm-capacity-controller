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
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"golang.org/x/sys/unix"
)

const (
	HostModeCoexistenceScoped = "coexistence_scoped"
	HostModeDedicated         = "dedicated_host"
)

// UnitOrderRequirement specifies required systemd ordering directives for one
// installed guarded-dir unit file.
type UnitOrderRequirement struct {
	UnitPath        string   `json:"unit_path"`
	RequiredAfter   []string `json:"required_after,omitempty"`
	RequiredBefore  []string `json:"required_before,omitempty"`
	RequiredRequire []string `json:"required_requires,omitempty"`
}

// OnboardingConfig describes a host's guarded-dir setup and onboarding checks.
type OnboardingConfig struct {
	Host                    string                 `json:"host"`
	HostMode                string                 `json:"host_mode"`
	UseDeviceMapper         bool                   `json:"use_device_mapper"`
	BackingDirectory        string                 `json:"backing_directory"`
	SourceRootDirectory     string                 `json:"source_root_directory"`
	JournalDirectory        string                 `json:"journal_directory"`
	LoopReservationDir      string                 `json:"loop_reservation_dir"`
	AnchorStateDirectory    string                 `json:"anchor_state_directory"`
	SetupStateFile          string                 `json:"setup_state_file"`
	DedicatedSlice          string                 `json:"dedicated_slice"`
	DaemonAppArmorProfile   string                 `json:"daemon_apparmor_profile"`
	OwnerAppArmorProfile    string                 `json:"owner_apparmor_profile"`
	ExistingIncusPools      []string               `json:"existing_incus_pools,omitempty"`
	PreservedBootMounts     []string               `json:"preserved_boot_mounts,omitempty"`
	FixedMedia              []FixedMedium          `json:"fixed_media,omitempty"`
	RequiredUnitOrdering    []UnitOrderRequirement `json:"required_unit_ordering,omitempty"`
	SignerSeedPaths         map[string]string      `json:"signer_seed_paths,omitempty"`
	CustodyPreflightPath    string                 `json:"custody_preflight_path,omitempty"`
	ExclusionPreflightPath  string                 `json:"exclusion_preflight_path,omitempty"`
	FencePreflightPath      string                 `json:"fence_preflight_path,omitempty"`
	MinFreeBytes            uint64                 `json:"min_free_bytes"`
	SubordinateIDAccount    string                 `json:"subordinate_id_account,omitempty"`
	RequireCleanSetupRecord bool                   `json:"require_clean_setup_record"`
}

func (c OnboardingConfig) Digest() string {
	return commitment("garm-dir-host-onboarding-config/v1", c)
}

// MountIdentitySnapshot captures immutable device/inode/mount identity for
// preserved existing Incus pools and boot mounts.
type MountIdentitySnapshot struct {
	Path        string `json:"path"`
	Exists      bool   `json:"exists"`
	MountID     uint64 `json:"mount_id"`
	Inode       uint64 `json:"inode"`
	DeviceMajor uint32 `json:"device_major"`
	DeviceMinor uint32 `json:"device_minor"`
}

// SetupState records durable repeatable-setup progress. An incomplete or failed
// setup leaves the host strictly ineligible for shared scaling with zero
// fallback to an unverified dir pool.
type SetupState struct {
	Status                  string                           `json:"status"`
	Host                    string                           `json:"host"`
	HostMode                string                           `json:"host_mode"`
	BootID                  string                           `json:"boot_id"`
	ConfigSHA256            string                           `json:"config_sha256"`
	StartedAt               time.Time                        `json:"started_at"`
	CompletedAt             *time.Time                       `json:"completed_at,omitempty"`
	CompletedSteps          []string                         `json:"completed_steps,omitempty"`
	PreservedPoolsSnapshot  map[string]MountIdentitySnapshot `json:"preserved_pools_snapshot,omitempty"`
	PreservedMountsSnapshot map[string]MountIdentitySnapshot `json:"preserved_mounts_snapshot,omitempty"`
	FailureReason           string                           `json:"failure_reason,omitempty"`
}

// OnboardingCheck is one structured readiness check entry.
type OnboardingCheck struct {
	Category    string `json:"category"`
	Name        string `json:"name"`
	Passed      bool   `json:"passed"`
	Detail      string `json:"detail,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// OnboardingReport is the structured, deterministic onboarding gate output.
type OnboardingReport struct {
	Host                     string                           `json:"host"`
	HostMode                 string                           `json:"host_mode"`
	BirthOnlyReady           bool                             `json:"birth_only_ready,omitempty"`
	EligibleForSharedScaling bool                             `json:"eligible_for_shared_scaling"`
	CoexistenceStatus        string                           `json:"coexistence_status"`
	DedicatedHostRecommended bool                             `json:"dedicated_host_recommended,omitempty"`
	SetupStatus              string                           `json:"setup_status"`
	ConfigSHA256             string                           `json:"config_sha256"`
	PreservedExistingPools   map[string]MountIdentitySnapshot `json:"preserved_existing_pools,omitempty"`
	PreservedBootMounts      map[string]MountIdentitySnapshot `json:"preserved_boot_mounts,omitempty"`
	Checks                   []OnboardingCheck                `json:"checks"`
	MissingItems             []string                         `json:"missing_items,omitempty"`
}

// OnboardingProbe abstracts host kernel and filesystem reads so unit tests can
// exercise every failure, coexistence conflict, and interrupted-setup edge
// without touching live host infrastructure.
type OnboardingProbe struct {
	OSReleasePath         string
	KernelRelease         func() string
	SysRoot               string
	ProcRoot              string
	DevRoot               string
	SubUIDPath            string
	SubGIDPath            string
	CheckCgroup2          func(path string) bool
	CheckBPFFS            func(path string) bool
	CheckExt4RW           func(path string) (uint64, bool)
	StatDevice            func(path string) (uint64, bool)
	StatMount             func(path string) (MountIdentitySnapshot, error)
	CheckCharDevice       func(path string, major, minor uint32) bool
	GlobalLoopDMBlocked   func() (bool, string)
	ReadFile              func(path string) ([]byte, error)
	StatSecureSeed        func(path string) (digest string, ok bool)
	CheckHostBootID       func() string
	PreflightReadySummary func(path string) (bool, string)
}

func defaultOnboardingProbe() OnboardingProbe {
	return OnboardingProbe{
		OSReleasePath: "/etc/os-release",
		KernelRelease: func() string {
			var uts unix.Utsname
			if unix.Uname(&uts) != nil {
				return ""
			}
			return unix.ByteSliceToString(uts.Release[:])
		},
		SysRoot:    "/sys",
		ProcRoot:   "/proc",
		DevRoot:    "/dev",
		SubUIDPath: "/etc/subuid",
		SubGIDPath: "/etc/subgid",
		CheckCgroup2: func(path string) bool {
			var fs unix.Statfs_t
			return unix.Statfs(path, &fs) == nil && fs.Type == unix.CGROUP2_SUPER_MAGIC
		},
		CheckBPFFS: func(path string) bool {
			var fs unix.Statfs_t
			return unix.Statfs(path, &fs) == nil && fs.Type == unix.BPF_FS_MAGIC
		},
		CheckExt4RW: func(path string) (uint64, bool) {
			var st unix.Stat_t
			var fs unix.Statfs_t
			if unix.Stat(path, &st) != nil || st.Uid != 0 || st.Gid != 0 || st.Mode != unix.S_IFDIR|0700 {
				return 0, false
			}
			if unix.Statfs(path, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY != 0 || fs.Frsize <= 0 {
				return 0, false
			}
			return fs.Bavail * uint64(fs.Frsize), true
		},
		StatDevice: func(path string) (uint64, bool) {
			var st unix.Stat_t
			if unix.Stat(path, &st) != nil {
				return 0, false
			}
			return uint64(st.Dev), true
		},
		StatMount: func(path string) (MountIdentitySnapshot, error) {
			snap := MountIdentitySnapshot{Path: path}
			const mask = unix.STATX_TYPE | unix.STATX_INO | unix.STATX_MNT_ID_UNIQUE
			var st unix.Statx_t
			err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW|unix.AT_STATX_DONT_SYNC, mask, &st)
			if err != nil {
				if errors.Is(err, unix.ENOENT) {
					return snap, nil
				}
				return snap, err
			}
			snap.Exists = true
			snap.MountID = st.Mnt_id
			snap.Inode = st.Ino
			snap.DeviceMajor = st.Dev_major
			snap.DeviceMinor = st.Dev_minor
			return snap, nil
		},
		CheckCharDevice: func(path string, major, minor uint32) bool {
			var st unix.Stat_t
			return unix.Stat(path, &st) == nil &&
				st.Mode&unix.S_IFMT == unix.S_IFCHR &&
				unix.Major(uint64(st.Rdev)) == major &&
				unix.Minor(uint64(st.Rdev)) == minor
		},
		GlobalLoopDMBlocked: func() (bool, string) {
			// Check whether a host-wide AppArmor or systemd drop-in globally denies
			// loop/dm outside our dedicated slice; default false unless detected.
			raw, err := os.ReadFile("/etc/modprobe.d/garm-global-loop-block.conf")
			if err == nil && len(bytes.TrimSpace(raw)) > 0 {
				return true, "host_wide_loop_modprobe_block_detected"
			}
			return false, ""
		},
		ReadFile: os.ReadFile,
		StatSecureSeed: func(path string) (string, bool) {
			if !filepath.IsAbs(path) || filepath.Clean(path) != path {
				return "", false
			}
			var st unix.Stat_t
			if unix.Lstat(path, &st) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Size <= 0 || st.Size > 256 {
				return "", false
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return "", false
			}
			sum := sha256.Sum256(bytes.TrimSpace(raw))
			return hex.EncodeToString(sum[:]), true
		},
		CheckHostBootID: readHostBootID,
		PreflightReadySummary: func(path string) (bool, string) {
			raw, err := securefiles.Read(path, 1<<20)
			if err != nil {
				return false, "preflight_report_unreadable"
			}
			var doc struct {
				Status      string   `json:"status"`
				Ready       bool     `json:"ready"`
				HoldReasons []string `json:"hold_reasons"`
			}
			if json.Unmarshal(raw, &doc) != nil {
				return false, "preflight_report_malformed"
			}
			if len(doc.HoldReasons) > 0 {
				return false, strings.Join(doc.HoldReasons, ",")
			}
			if doc.Ready || strings.HasPrefix(doc.Status, "ready") {
				return true, doc.Status
			}
			return false, doc.Status
		},
	}
}

func pathOverlaps(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if ca == cb {
		return true
	}
	if ca == "/" || cb == "/" {
		return false
	}
	return strings.HasPrefix(ca, cb+"/") || strings.HasPrefix(cb, ca+"/")
}

// CheckUnitOrdering validates a rendered unit against the same requirements as host onboarding.
func CheckUnitOrdering(raw string, req UnitOrderRequirement) (bool, string) {
	after := map[string]bool{}
	before := map[string]bool{}
	requires := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "After="):
			for _, f := range strings.Fields(strings.TrimPrefix(line, "After=")) {
				after[f] = true
			}
		case strings.HasPrefix(line, "Before="):
			for _, f := range strings.Fields(strings.TrimPrefix(line, "Before=")) {
				before[f] = true
			}
		case strings.HasPrefix(line, "Requires="), strings.HasPrefix(line, "BindsTo="):
			val := line[strings.IndexByte(line, '=')+1:]
			for _, f := range strings.Fields(val) {
				requires[f] = true
			}
		}
	}
	var missing []string
	for _, want := range req.RequiredAfter {
		if !after[want] {
			missing = append(missing, "After="+want)
		}
	}
	for _, want := range req.RequiredBefore {
		if !before[want] {
			missing = append(missing, "Before="+want)
		}
	}
	for _, want := range req.RequiredRequire {
		if !requires[want] {
			missing = append(missing, "Requires="+want)
		}
	}
	if len(missing) > 0 {
		return false, "missing directives: " + strings.Join(missing, ", ")
	}
	return true, "ordering verified"
}

// CheckHostOnboarding performs strictly read-only host onboarding and
// coexistence verification and reports every missing prerequisite clearly.
func CheckHostOnboarding(ctx context.Context, cfg OnboardingConfig) OnboardingReport {
	return checkSuccessorOnboarding(ctx, cfg, setupRecordProbe(cfg))
}

func checkHostOnboarding(ctx context.Context, cfg OnboardingConfig, probe OnboardingProbe) OnboardingReport {
	report := OnboardingReport{
		Host:                   cfg.Host,
		HostMode:               cfg.HostMode,
		CoexistenceStatus:      "verified",
		SetupStatus:            "unverified",
		ConfigSHA256:           cfg.Digest(),
		PreservedExistingPools: map[string]MountIdentitySnapshot{},
		PreservedBootMounts:    map[string]MountIdentitySnapshot{},
	}
	add := func(cat, name string, passed bool, detail, remediation, missingCode string) {
		report.Checks = append(report.Checks, OnboardingCheck{
			Category:    cat,
			Name:        name,
			Passed:      passed,
			Detail:      detail,
			Remediation: remediation,
		})
		if !passed && missingCode != "" {
			report.MissingItems = append(report.MissingItems, missingCode)
		}
	}

	if ctx == nil || ctx.Err() != nil {
		add("kernel_and_policy", "context", false, "context canceled", "retry check", "context_canceled")
		return report
	}
	if cfg.Host == "" || (cfg.HostMode != HostModeCoexistenceScoped && cfg.HostMode != HostModeDedicated) {
		add("kernel_and_policy", "host_mode", false, "invalid host or host_mode", "set host_mode to coexistence_scoped or dedicated_host", "invalid_host_mode")
		return report
	}

	// 1. Kernel & policy support
	osRaw, osErr := probe.ReadFile(probe.OSReleasePath)
	osText := string(osRaw)
	isDebian13 := osErr == nil && strings.Contains(osText, "ID=debian") && strings.Contains(osText, `VERSION_ID="13"`)
	add("kernel_and_policy", "debian_13_os", isDebian13, "Debian 13 required", "provision a Debian 13 host", "os_not_debian_13")

	krel := ""
	if probe.KernelRelease != nil {
		krel = probe.KernelRelease()
	}
	add("kernel_and_policy", "linux_6_12_kernel", strings.HasPrefix(krel, "6.12."), "kernel="+krel, "boot Linux 6.12.*", "kernel_not_linux_6_12")
	add("kernel_and_policy", "cgroup2fs", probe.CheckCgroup2 != nil && probe.CheckCgroup2(filepath.Join(probe.SysRoot, "fs/cgroup")), "cgroup v2 unified hierarchy", "enable cgroup v2", "cgroup2fs_missing")
	add("kernel_and_policy", "bpffs", probe.CheckBPFFS != nil && probe.CheckBPFFS(filepath.Join(probe.SysRoot, "fs/bpf")), "bpffs mounted for pinned device filter", "mount bpffs at /sys/fs/bpf", "bpffs_missing")

	daemonAAOK := verifyAppArmorActive(probe.SysRoot, cfg.DaemonAppArmorProfile) == nil
	add("kernel_and_policy", "apparmor_daemon_profile", daemonAAOK, cfg.DaemonAppArmorProfile, "load daemon AppArmor profile in enforce mode", "apparmor_daemon_profile_not_enforced")
	ownerAAOK := cfg.OwnerAppArmorProfile != "" && verifyAppArmorActive(probe.SysRoot, cfg.OwnerAppArmorProfile) == nil
	add("kernel_and_policy", "apparmor_owner_profile", ownerAAOK, cfg.OwnerAppArmorProfile, "load garm-dir-capsule-owner AppArmor profile in enforce mode", "apparmor_owner_profile_not_enforced")

	loopCtlOK := probe.CheckCharDevice != nil && probe.CheckCharDevice(filepath.Join(probe.DevRoot, "loop-control"), 10, 237)
	add("kernel_and_policy", "loop_control_device", loopCtlOK, "/dev/loop-control (10:237)", "ensure loop kernel module is available", "loop_control_missing")
	if cfg.UseDeviceMapper {
		dmCtlOK := probe.CheckCharDevice != nil && probe.CheckCharDevice(filepath.Join(probe.DevRoot, "mapper/control"), 10, 236)
		add("kernel_and_policy", "dm_control_device", dmCtlOK, "/dev/mapper/control (10:236)", "ensure dm_mod kernel module is loaded", "dm_control_missing")
	}
	if cfg.SubordinateIDAccount != "" {
		subUIDRaw, err1 := probe.ReadFile(probe.SubUIDPath)
		subGIDRaw, err2 := probe.ReadFile(probe.SubGIDPath)
		prefix := cfg.SubordinateIDAccount + ":"
		hasSubIDs := err1 == nil && err2 == nil && strings.Contains(string(subUIDRaw), prefix) && strings.Contains(string(subGIDRaw), prefix)
		add("kernel_and_policy", "subordinate_id_range", hasSubIDs, cfg.SubordinateIDAccount, "allocate disjoint /etc/subuid and /etc/subgid ranges", "subordinate_id_range_missing")
	}

	// 2. Coexistence & preserved existing Incus pools / boot mounts
	coexistenceOK := true
	if cfg.CheckFixedMedia() != nil {
		coexistenceOK = false
		add("coexistence", "fixed_media", false, "invalid fixed media", "review original dedicated host media", "fixed_media_invalid")
	}
	if cfg.HostMode == HostModeCoexistenceScoped {
		if cfg.DedicatedSlice == "" || !strings.HasSuffix(cfg.DedicatedSlice, ".slice") {
			coexistenceOK = false
			add("coexistence", "scoped_dedicated_slice", false, "dedicated slice missing", "scope BPF/AppArmor controls to a dedicated top-level slice (e.g. garmdirpilot.slice), never host-wide", "dedicated_slice_unscoped")
		} else {
			add("coexistence", "scoped_dedicated_slice", true, cfg.DedicatedSlice, "", "")
		}
		if probe.GlobalLoopDMBlocked != nil {
			if blocked, reason := probe.GlobalLoopDMBlocked(); blocked {
				coexistenceOK = false
				report.DedicatedHostRecommended = true
				add("coexistence", "no_conflicting_host_wide_loop_dm_restriction", false, reason,
					"exclude this shared host or provision a supported dedicated_host runner node", "host_excluded_coexistence_conflict")
			} else {
				add("coexistence", "no_conflicting_host_wide_loop_dm_restriction", true, "no conflicting host-wide loop/DM block", "", "")
			}
		}
	}
	managedDirs := []string{cfg.BackingDirectory, cfg.SourceRootDirectory, cfg.JournalDirectory, cfg.LoopReservationDir}
	for _, poolPath := range cfg.ExistingIncusPools {
		snap, err := probe.StatMount(poolPath)
		report.PreservedExistingPools[poolPath] = snap
		overlaps := false
		for _, md := range managedDirs {
			if md != "" && pathOverlaps(poolPath, md) {
				overlaps = true
			}
		}
		ok := err == nil && snap.Exists && !overlaps
		if !ok {
			coexistenceOK = false
			report.DedicatedHostRecommended = true
		}
		add("coexistence", "preserve_incus_pool:"+poolPath, ok,
			fmt.Sprintf("exists=%v overlap=%v", snap.Exists, overlaps),
			"keep guarded-dir paths disjoint from existing Incus pools or exclude host",
			"existing_incus_pool_conflict_or_missing")
	}
	for _, mountPath := range cfg.PreservedBootMounts {
		snap, err := probe.StatMount(mountPath)
		report.PreservedBootMounts[mountPath] = snap
		for _, m := range cfg.FixedMedia {
			if m.Root.Path == mountPath && m.Root != snap {
				err = ErrHeld
			}
		}
		overlaps := false
		for _, md := range managedDirs {
			if md != "" && mountPath != "/" && pathOverlaps(mountPath, md) {
				overlaps = true
			}
		}
		ok := err == nil && snap.Exists && !overlaps
		if !ok {
			coexistenceOK = false
			report.DedicatedHostRecommended = true
		}
		add("coexistence", "preserve_boot_mount:"+mountPath, ok,
			fmt.Sprintf("exists=%v overlap=%v", snap.Exists, overlaps),
			"preserve existing boot and static loop mounts without overlap or use dedicated_host",
			"preserved_boot_mount_conflict_or_missing")
	}
	if !coexistenceOK {
		report.CoexistenceStatus = "excluded_conflict"
	}

	// 3. Verified mount & service ordering + setup completion
	freeBytes, backingOK := uint64(0), false
	if probe.CheckExt4RW != nil && cfg.BackingDirectory != "" {
		freeBytes, backingOK = probe.CheckExt4RW(cfg.BackingDirectory)
	}
	add("mount_and_service_ordering", "backing_dir_ext4_root_0700", backingOK, cfg.BackingDirectory, "create root:root 0700 backing dir on rw ext4", "backing_dir_unverified")

	separateAnchorDev := false
	if probe.StatDevice != nil && cfg.BackingDirectory != "" && cfg.AnchorStateDirectory != "" {
		devA, okA := probe.StatDevice(cfg.BackingDirectory)
		devB, okB := probe.StatDevice(cfg.AnchorStateDirectory)
		separateAnchorDev = okA && okB && devA != devB
	}
	add("mount_and_service_ordering", "separate_anchor_restore_domain", separateAnchorDev, cfg.AnchorStateDirectory,
		"mount anchor/fence state on a separate device (st_dev) outside controller rollback domain", "anchor_same_device_as_backing")

	for _, u := range cfg.RequiredUnitOrdering {
		raw, err := probe.ReadFile(u.UnitPath)
		if err != nil {
			add("mount_and_service_ordering", "unit_order:"+filepath.Base(u.UnitPath), false, "unit unreadable",
				"install reviewed systemd unit with verified mount/service ordering", "unit_ordering_missing:"+filepath.Base(u.UnitPath))
			continue
		}
		ok, detail := CheckUnitOrdering(string(raw), u)
		add("mount_and_service_ordering", "unit_order:"+filepath.Base(u.UnitPath), ok, detail,
			"align After=/Requires=/Before= ordering in systemd unit", "unit_ordering_invalid:"+filepath.Base(u.UnitPath))
	}

	if cfg.SetupStateFile != "" {
		raw, err := probe.ReadFile(cfg.SetupStateFile)
		if err != nil {
			report.SetupStatus = "missing"
			if cfg.RequireCleanSetupRecord {
				add("mount_and_service_ordering", "setup_state_completed", false, "setup state file missing",
					"run repeatable host setup to completion; incomplete setup stays ineligible", "setup_incomplete_or_failed")
			}
		} else {
			var st SetupState
			if json.Unmarshal(raw, &st) != nil {
				report.SetupStatus = "corrupt"
				add("mount_and_service_ordering", "setup_state_completed", false, "corrupt setup-state.json",
					"re-run setup cleanly after inspecting host state", "setup_incomplete_or_failed")
			} else {
				report.SetupStatus = st.Status
				ok := st.Status == "completed" && st.ConfigSHA256 == cfg.Digest() && st.FailureReason == ""
				if cfg.RequireCleanSetupRecord {
					ok = ok && st.Host == cfg.Host && st.HostMode == cfg.HostMode && st.BootID != "" && probe.CheckHostBootID != nil && st.BootID == probe.CheckHostBootID() &&
						maps.Equal(st.PreservedPoolsSnapshot, report.PreservedExistingPools) && maps.Equal(st.PreservedMountsSnapshot, report.PreservedBootMounts) &&
						!st.StartedAt.IsZero() && st.CompletedAt != nil && !st.CompletedAt.Before(st.StartedAt) && !st.CompletedAt.After(time.Now())
				}
				add("mount_and_service_ordering", "setup_state_completed", ok,
					fmt.Sprintf("status=%s failure=%s", st.Status, st.FailureReason),
					"failed or interrupted setup stays ineligible for shared scaling", "setup_incomplete_or_failed")
			}
		}
	}

	// 4. Custody service & signer isolation
	seenDigests := map[string]string{}
	signersOK := len(cfg.SignerSeedPaths) >= 3
	signerDetail := "verified distinct 0600 root-owned signers"
	if !signersOK {
		signerDetail = "require at least distinct owner, custodian, and exclusion signer seeds"
	} else {
		for role, path := range cfg.SignerSeedPaths {
			dig, ok := probe.StatSecureSeed(path)
			if !ok {
				signersOK = false
				signerDetail = "unreadable or insecure seed for role " + role
				break
			}
			if prev, dup := seenDigests[dig]; dup {
				signersOK = false
				signerDetail = fmt.Sprintf("duplicate signing seed shared between %s and %s", prev, role)
				break
			}
			seenDigests[dig] = role
		}
	}
	add("custody_and_signer", "distinct_role_signers", signersOK, signerDetail,
		"provision distinct 0600 root-owned Ed25519 seeds per role outside writer restore domain", "signer_isolation_unverified")

	for name, path := range map[string]string{
		"custodian_preflight":           cfg.CustodyPreflightPath,
		"exclusion_authority_preflight": cfg.ExclusionPreflightPath,
		"generation_fence_preflight":    cfg.FencePreflightPath,
	} {
		if path == "" {
			add("custody_and_signer", name, false, "preflight path not configured",
				"run "+name+" and supply its verified output", name+"_missing")
			continue
		}
		ok, detail := probe.PreflightReadySummary(path)
		add("custody_and_signer", name, ok, detail, "resolve preflight hold reasons before commissioning", name+"_not_ready")
	}

	// 5. Storage readiness (no silent fallback to unverified dir pool)
	headroomOK := backingOK && freeBytes >= cfg.MinFreeBytes && cfg.MinFreeBytes > 0
	add("storage_readiness", "backing_headroom", headroomOK,
		fmt.Sprintf("available=%d required_min=%d", freeBytes, cfg.MinFreeBytes),
		"ensure sufficient ext4 backing headroom; never fall back to an unverified dir pool", "insufficient_storage_headroom")

	report.EligibleForSharedScaling = len(report.MissingItems) == 0 && coexistenceOK
	return report
}

// SetupResult summarizes one repeatable host setup invocation.
type SetupResult struct {
	DryRun   bool             `json:"dry_run"`
	Applied  bool             `json:"applied"`
	State    SetupState       `json:"state"`
	Actions  []string         `json:"actions"`
	Report   OnboardingReport `json:"report"`
	Rejected string           `json:"rejected,omitempty"`
}

// RunRepeatableSetup executes repeatable, idempotent host directory and
// onboarding setup while preserving existing Incus pools and boot mounts.
// If any check fails or setup is interrupted, setup-state.json records the
// incomplete/failed status and the host stays ineligible for shared scaling.
func RunRepeatableSetup(ctx context.Context, cfg OnboardingConfig, apply bool) (SetupResult, error) {
	return runRepeatableSetup(ctx, cfg, apply, setupRecordProbe(cfg))
}

func runRepeatableSetup(ctx context.Context, cfg OnboardingConfig, apply bool, probe OnboardingProbe) (SetupResult, error) {
	return runHostSetup(ctx, cfg, apply, probe, false)
}

// RunBirthOnlySetup performs reviewed physical host setup without claiming a
// fenced allocation, custody receipt, or runnable native owner already exists.
func RunBirthOnlySetup(ctx context.Context, cfg OnboardingConfig, apply bool) (SetupResult, error) {
	return runHostSetup(ctx, cfg, apply, defaultOnboardingProbe(), true)
}
func runHostSetup(ctx context.Context, cfg OnboardingConfig, apply bool, probe OnboardingProbe, birthOnly bool) (SetupResult, error) {
	out := SetupResult{DryRun: !apply}
	if ctx == nil || ctx.Err() != nil || cfg.Host == "" || !filepath.IsAbs(cfg.SetupStateFile) || filepath.Clean(cfg.SetupStateFile) != cfg.SetupStateFile || cfg.SetupStateFile == "/" ||
		(cfg.HostMode != HostModeCoexistenceScoped && cfg.HostMode != HostModeDedicated) {
		out.Rejected = "invalid_onboarding_config"
		return out, ErrHeld
	}
	if cfg.CheckFixedMedia() != nil {
		return out, ErrHeld
	}
	targetDirs := []string{cfg.BackingDirectory, cfg.SourceRootDirectory, cfg.JournalDirectory, cfg.LoopReservationDir}
	for _, d := range targetDirs {
		if d == "" || !filepath.IsAbs(d) || filepath.Clean(d) != d || d == "/" {
			out.Rejected = "invalid_target_directory"
			return out, ErrHeld
		}
		for _, pool := range cfg.ExistingIncusPools {
			if pathOverlaps(d, pool) {
				out.Rejected = "target_overlaps_existing_incus_pool"
				return out, ErrHeld
			}
		}
		for _, mnt := range cfg.PreservedBootMounts {
			if mnt != "/" && pathOverlaps(d, mnt) {
				out.Rejected = "target_overlaps_preserved_boot_mount"
				return out, ErrHeld
			}
		}
	}

	beforePools := map[string]MountIdentitySnapshot{}
	for _, pool := range cfg.ExistingIncusPools {
		snap, err := probe.StatMount(pool)
		if err != nil || !snap.Exists {
			out.Rejected = "existing_incus_pool_missing_before_setup"
			return out, ErrHeld
		}
		beforePools[pool] = snap
	}
	beforeMounts := map[string]MountIdentitySnapshot{}
	for _, mnt := range cfg.PreservedBootMounts {
		snap, err := probe.StatMount(mnt)
		if err != nil || !snap.Exists {
			out.Rejected = "preserved_boot_mount_missing_before_setup"
			return out, ErrHeld
		}
		beforeMounts[mnt] = snap
	}

	out.Actions = append(out.Actions,
		"snapshot existing Incus pools and boot mounts (read-only)",
		"ensure root:root 0700 directories: "+strings.Join(targetDirs, ", "),
		"verify kernel, policy, coexistence, mount/service ordering, custody/signer, and storage readiness",
		"mark setup-state.json completed only if every check passes",
	)
	if !apply {
		out.Report = checkSuccessorOnboarding(ctx, cfg, probe)
		return out, nil
	}

	if os.MkdirAll(filepath.Dir(cfg.SetupStateFile), 0700) != nil {
		return out, ErrHeld
	}
	dir, err := lockSetupDirectory(cfg.SetupStateFile)
	if err != nil {
		return out, err
	}
	defer dir.Close()
	boot := ""
	if probe.CheckHostBootID != nil {
		boot = probe.CheckHostBootID()
	}
	state := SetupState{
		Status:                  "in_progress",
		Host:                    cfg.Host,
		HostMode:                cfg.HostMode,
		BootID:                  boot,
		ConfigSHA256:            cfg.Digest(),
		StartedAt:               time.Now().UTC(),
		PreservedPoolsSnapshot:  beforePools,
		PreservedMountsSnapshot: beforeMounts,
	}
	writeState := func(s SetupState) error {
		f, err := os.CreateTemp(filepath.Dir(cfg.SetupStateFile), ".host-setup-*")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		if _, err = f.Write(canonical(s)); err == nil {
			err = f.Sync()
		}
		if closeErr := f.Close(); err != nil || closeErr != nil {
			return ErrHeld
		}
		if os.Rename(f.Name(), cfg.SetupStateFile) != nil {
			return ErrHeld
		}
		return dir.Sync()
	}
	if err := writeState(state); err != nil {
		out.Rejected = "setup_state_write_failed"
		return out, ErrHeld
	}
	state.CompletedSteps = append(state.CompletedSteps, "snapshot_preserved_pools_and_mounts")

	for _, d := range targetDirs {
		if err := os.MkdirAll(d, 0700); err != nil {
			state.Status = "failed"
			state.FailureReason = "mkdir_failed:" + d
			_ = writeState(state)
			out.State = state
			return out, ErrHeld
		}
		if err := os.Chmod(d, 0700); err != nil {
			state.Status = "failed"
			state.FailureReason = "chmod_failed:" + d
			_ = writeState(state)
			out.State = state
			return out, ErrHeld
		}
	}
	state.CompletedSteps = append(state.CompletedSteps, "ensure_private_0700_directories")

	// Verify existing Incus pools and boot mounts were NOT disturbed.
	for pool, before := range beforePools {
		after, err := probe.StatMount(pool)
		if err != nil || after != before {
			state.Status = "failed"
			state.FailureReason = "existing_incus_pool_disturbed:" + pool
			_ = writeState(state)
			out.State = state
			return out, ErrHeld
		}
	}
	for mnt, before := range beforeMounts {
		after, err := probe.StatMount(mnt)
		if err != nil || after != before {
			state.Status = "failed"
			state.FailureReason = "preserved_boot_mount_disturbed:" + mnt
			_ = writeState(state)
			out.State = state
			return out, ErrHeld
		}
	}
	state.CompletedSteps = append(state.CompletedSteps, "verify_preserved_pools_and_mounts_intact")

	// Check all non-setup-state onboarding prerequisites before marking completed.
	checkCfg := cfg
	checkCfg.RequireCleanSetupRecord = false
	checkCfg.SetupStateFile = ""
	preReport := checkHostOnboarding(ctx, checkCfg, probe)
	if !birthOnly && cfg.RequireCleanSetupRecord && !matchingPreflights(cfg) {
		preReport.EligibleForSharedScaling = false
		preReport.MissingItems = append(preReport.MissingItems, "role_preflights_unverified")
	}
	if !preReport.EligibleForSharedScaling && !(birthOnly && eligibleForHostBirth(preReport)) {
		state.Status = "failed"
		state.FailureReason = "missing_prerequisites:" + strings.Join(preReport.MissingItems, ",")
		_ = writeState(state)
		out.State = state
		out.Report = checkSuccessorOnboarding(ctx, cfg, probe)
		return out, ErrHeld
	}

	now := time.Now().UTC()
	state.Status = "completed"
	state.CompletedAt = &now
	if birthOnly {
		state.Status = "commissioned_for_birth"
		state.CompletedSteps = append(state.CompletedSteps, "non_runnable_host_prerequisites_verified")
	} else {
		state.CompletedSteps = append(state.CompletedSteps, "all_onboarding_checks_passed")
	}
	if err := writeState(state); err != nil {
		out.Rejected = "setup_state_commit_failed"
		return out, ErrHeld
	}
	out.Applied = true
	out.State = state
	out.Report = checkSuccessorOnboarding(ctx, cfg, probe)
	if !out.Report.EligibleForSharedScaling && !(birthOnly && birthHostReady(ctx, cfg, probe) == nil) {
		return out, ErrHeld
	}
	out.Report.BirthOnlyReady = birthOnly && birthHostReady(ctx, cfg, probe) == nil
	return out, nil
}
