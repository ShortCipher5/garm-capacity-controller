//go:build linux

package dircustody

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func makeSyntheticOnboardingFixture(t *testing.T) (OnboardingConfig, OnboardingProbe, string) {
	t.Helper()
	root := t.TempDir()
	sysRoot := filepath.Join(root, "sys")
	for _, p := range []string{
		filepath.Join(sysRoot, "kernel/security/apparmor"),
		filepath.Join(sysRoot, "module/apparmor/parameters"),
		filepath.Join(root, "etc/systemd/system"),
		filepath.Join(root, "existing/incus/pool"),
		filepath.Join(root, "existing/gcc-ci-loop"),
		filepath.Join(root, "anchor-separate-dev"),
		filepath.Join(root, "preflights"),
	} {
		if err := os.MkdirAll(p, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sysRoot, "kernel/security/lsm"), []byte("lockdown,capability,apparmor\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysRoot, "module/apparmor/parameters/enabled"), []byte("Y\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysRoot, "kernel/security/apparmor/profiles"), []byte("garm-dir-private-daemon-host-a (enforce)\ngarm-dir-capsule-owner (enforce)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	osRelease := filepath.Join(root, "etc/os-release")
	if err := os.WriteFile(osRelease, []byte("ID=debian\nVERSION_ID=\"13\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	subUID := filepath.Join(root, "etc/subuid")
	subGID := filepath.Join(root, "etc/subgid")
	_ = os.WriteFile(subUID, []byte("garm-capacity-native:1000000:65536\n"), 0644)
	_ = os.WriteFile(subGID, []byte("garm-capacity-native:1000000:65536\n"), 0644)

	unitPath := filepath.Join(root, "etc/systemd/system/garm-dir-owner.service")
	_ = os.WriteFile(unitPath, []byte("[Unit]\nAfter=local-fs.target garm-dir-custodian.service garm-dir-exclusion-authority.service garm-dir-fence.service\nRequires=garm-dir-custodian.service garm-dir-exclusion-authority.service\nBefore=garm-tier1-writer-dir.service\n"), 0644)

	readyJSON := []byte(`{"status":"ready_for_platform_custody","ready":true,"hold_reasons":[]}`)
	custPF := filepath.Join(root, "preflights/custodian.json")
	exclPF := filepath.Join(root, "preflights/exclusion.json")
	fencePF := filepath.Join(root, "preflights/fence.json")
	_ = os.WriteFile(custPF, readyJSON, 0600)
	_ = os.WriteFile(exclPF, readyJSON, 0600)
	_ = os.WriteFile(fencePF, readyJSON, 0600)

	cfg := OnboardingConfig{
		Host:                    "host-a",
		HostMode:                HostModeCoexistenceScoped,
		UseDeviceMapper:         true,
		BackingDirectory:        filepath.Join(root, "garm/backing"),
		SourceRootDirectory:     filepath.Join(root, "garm/mounts"),
		JournalDirectory:        filepath.Join(root, "garm/journal"),
		LoopReservationDir:      filepath.Join(root, "garm/locks"),
		AnchorStateDirectory:    filepath.Join(root, "anchor-separate-dev"),
		SetupStateFile:          filepath.Join(root, "garm/setup-state.json"),
		DedicatedSlice:          "garmdirpilot.slice",
		DaemonAppArmorProfile:   "garm-dir-private-daemon-host-a",
		OwnerAppArmorProfile:    "garm-dir-capsule-owner",
		ExistingIncusPools:      []string{filepath.Join(root, "existing/incus/pool")},
		PreservedBootMounts:     []string{filepath.Join(root, "existing/gcc-ci-loop")},
		CustodyPreflightPath:    custPF,
		ExclusionPreflightPath:  exclPF,
		FencePreflightPath:      fencePF,
		MinFreeBytes:            1 << 30,
		SubordinateIDAccount:    "garm-capacity-native",
		RequireCleanSetupRecord: true,
		RequiredUnitOrdering: []UnitOrderRequirement{
			{
				UnitPath:        unitPath,
				RequiredAfter:   []string{"local-fs.target", "garm-dir-custodian.service", "garm-dir-exclusion-authority.service", "garm-dir-fence.service"},
				RequiredRequire: []string{"garm-dir-custodian.service", "garm-dir-exclusion-authority.service"},
				RequiredBefore:  []string{"garm-tier1-writer-dir.service"},
			},
		},
		SignerSeedPaths: map[string]string{
			"owner":     "/etc/garm/owner.seed",
			"custodian": "/etc/garm/custodian.seed",
			"exclusion": "/etc/garm/exclusion.seed",
		},
	}

	probe := defaultOnboardingProbe()
	probe.OSReleasePath = osRelease
	probe.KernelRelease = func() string { return "6.12.27-amd64" }
	probe.SysRoot = sysRoot
	probe.SubUIDPath = subUID
	probe.SubGIDPath = subGID
	probe.CheckCgroup2 = func(string) bool { return true }
	probe.CheckBPFFS = func(string) bool { return true }
	probe.CheckExt4RW = func(p string) (uint64, bool) {
		info, err := os.Stat(p)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			return 0, false
		}
		return 10 << 30, true
	}
	probe.StatDevice = func(p string) (uint64, bool) {
		if p == cfg.AnchorStateDirectory {
			return 200, true
		}
		return 100, true
	}
	probe.StatMount = func(p string) (MountIdentitySnapshot, error) {
		_, err := os.Stat(p)
		if err != nil {
			return MountIdentitySnapshot{Path: p, Exists: false}, nil
		}
		return MountIdentitySnapshot{Path: p, Exists: true, MountID: 42, Inode: 100, DeviceMajor: 253, DeviceMinor: 1}, nil
	}
	probe.CheckCharDevice = func(p string, major, minor uint32) bool { return true }
	probe.GlobalLoopDMBlocked = func() (bool, string) { return false, "" }
	probe.StatSecureSeed = func(p string) (string, bool) {
		return commitment("seed-test", p), true
	}
	probe.CheckHostBootID = func() string { return "44444444-4444-4444-8444-444444444444" }
	return cfg, probe, root
}

func TestRepeatableSetupAndOnboardingEligibility(t *testing.T) {
	cfg, probe, _ := makeSyntheticOnboardingFixture(t)

	// Dry-run before apply reports missing setup_state and backing dir.
	dry, err := runRepeatableSetup(t.Context(), cfg, false, probe)
	if err != nil || !dry.DryRun || dry.Report.EligibleForSharedScaling {
		t.Fatalf("expected dry-run ineligible before apply, got %+v err=%v", dry, err)
	}
	if !slices.Contains(dry.Report.MissingItems, "setup_incomplete_or_failed") {
		t.Fatalf("expected setup_incomplete_or_failed in %v", dry.Report.MissingItems)
	}

	// Apply completes cleanly, preserves existing Incus pool & boot mount, and marks host eligible.
	res, err := runRepeatableSetup(t.Context(), cfg, true, probe)
	if err != nil || !res.Applied || res.State.Status != "completed" || !res.Report.EligibleForSharedScaling {
		t.Fatalf("expected completed eligible setup, got %+v err=%v", res, err)
	}
	if res.Report.CoexistenceStatus != "verified" || res.Report.DedicatedHostRecommended {
		t.Fatalf("unexpected coexistence status: %+v", res.Report)
	}

	// Setup is repeatable (idempotent re-run succeeds).
	res2, err := runRepeatableSetup(t.Context(), cfg, true, probe)
	if err != nil || !res2.Report.EligibleForSharedScaling {
		t.Fatalf("repeatable second run failed: %+v err=%v", res2, err)
	}
}

func TestOnboardingExcludesCoexistenceConflictInterruptedSetupAndMissingPrereqs(t *testing.T) {
	t.Run("coexistence_conflict_recommends_dedicated_host", func(t *testing.T) {
		cfg, probe, _ := makeSyntheticOnboardingFixture(t)
		probe.GlobalLoopDMBlocked = func() (bool, string) {
			return true, "host_wide_loop_dm_restriction_conflicts_with_static_mounts"
		}
		res, err := runRepeatableSetup(t.Context(), cfg, true, probe)
		if err == nil || res.Report.EligibleForSharedScaling || res.Report.CoexistenceStatus != "excluded_conflict" || !res.Report.DedicatedHostRecommended {
			t.Fatalf("expected coexistence exclusion + dedicated host recommendation, got %+v err=%v", res.Report, err)
		}
		if !slices.Contains(res.Report.MissingItems, "host_excluded_coexistence_conflict") {
			t.Fatalf("missing host_excluded_coexistence_conflict in %v", res.Report.MissingItems)
		}
	})

	t.Run("target_overlapping_existing_incus_pool_rejected_without_mutation", func(t *testing.T) {
		cfg, probe, _ := makeSyntheticOnboardingFixture(t)
		cfg.BackingDirectory = filepath.Join(cfg.ExistingIncusPools[0], "nested")
		res, err := runRepeatableSetup(t.Context(), cfg, true, probe)
		if err == nil || res.Rejected != "target_overlaps_existing_incus_pool" {
			t.Fatalf("expected overlap rejection, got %+v err=%v", res, err)
		}
	})

	t.Run("interrupted_setup_stays_ineligible_no_fallback", func(t *testing.T) {
		cfg, probe, _ := makeSyntheticOnboardingFixture(t)
		// Run setup once, then simulate interrupted setup-state.json.
		if _, err := runRepeatableSetup(t.Context(), cfg, true, probe); err != nil {
			t.Fatal(err)
		}
		interrupted := SetupState{
			Status:       "in_progress",
			Host:         cfg.Host,
			HostMode:     cfg.HostMode,
			ConfigSHA256: cfg.Digest(),
		}
		if err := os.WriteFile(cfg.SetupStateFile, canonical(interrupted), 0600); err != nil {
			t.Fatal(err)
		}
		report := checkHostOnboarding(t.Context(), cfg, probe)
		if report.EligibleForSharedScaling || report.SetupStatus != "in_progress" || !slices.Contains(report.MissingItems, "setup_incomplete_or_failed") {
			t.Fatalf("interrupted setup must stay ineligible, got %+v", report)
		}
	})

	t.Run("duplicate_signer_seed_and_bad_unit_ordering_reported", func(t *testing.T) {
		cfg, probe, _ := makeSyntheticOnboardingFixture(t)
		if _, err := runRepeatableSetup(t.Context(), cfg, true, probe); err != nil {
			t.Fatal(err)
		}
		// Share same seed digest across two roles and strip After= ordering.
		probe.StatSecureSeed = func(string) (string, bool) { return commitment("shared", "same"), true }
		_ = os.WriteFile(cfg.RequiredUnitOrdering[0].UnitPath, []byte("[Unit]\nAfter=local-fs.target\n"), 0644)
		report := checkHostOnboarding(t.Context(), cfg, probe)
		if report.EligibleForSharedScaling {
			t.Fatal("host with shared signer seed and broken unit ordering must be ineligible")
		}
		if !slices.Contains(report.MissingItems, "signer_isolation_unverified") {
			t.Fatalf("missing signer_isolation_unverified in %v", report.MissingItems)
		}
		if !slices.Contains(report.MissingItems, "unit_ordering_invalid:garm-dir-owner.service") {
			t.Fatalf("missing unit_ordering_invalid in %v", report.MissingItems)
		}
	})
}

func TestProspectiveCommissioningRequiresHostAndSeparateSetupStatus(t *testing.T) {
	cfg, probe, _ := makeSyntheticOnboardingFixture(t)
	probe.PreflightReadySummary = func(string) (bool, string) { return false, "awaiting first physical allocation" }
	result, err := runHostSetup(t.Context(), cfg, true, probe, true)
	if err != nil || result.Report.EligibleForSharedScaling || !result.Report.BirthOnlyReady || result.State.Status != "commissioned_for_birth" {
		t.Fatalf("standby setup: %+v %v", result, err)
	}
	if err := birthHostReady(t.Context(), cfg, probe); err != nil {
		t.Fatalf("verified standby host refused: %v", err)
	}
	probe.CheckHostBootID = func() string { return "55555555-5555-4555-8555-555555555555" }
	if birthHostReady(t.Context(), cfg, probe) == nil {
		t.Fatal("stale commissioning reboot accepted")
	}
	probe.CheckHostBootID = func() string { return result.State.BootID }
	probe.CheckBPFFS = func(string) bool { return false }
	if birthHostReady(t.Context(), cfg, probe) == nil {
		t.Fatal("missing host enforcement accepted")
	}
}

func TestOriginalHostCommissionCannotChangePoolBootOrNativeKey(t *testing.T) {
	path := t.TempDir()
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	claim := InitialHostCommission{BootID: "first-boot"}
	claim.Scope.PoolID = "first-pool"
	claim.Scope.NativeServerKey = "original-key"
	if checkHostCommissionSeal(dir, claim, false) == nil {
		t.Fatal("withdrawal created a new seal")
	}
	if err := checkHostCommissionSeal(dir, claim, true); err != nil {
		t.Fatal(err)
	}
	if err := checkHostCommissionSeal(dir, claim, false); err != nil {
		t.Fatal("existing seal rejected", err)
	}
	if err := checkHostCommissionSeal(dir, claim, true); err != nil {
		t.Fatal("identical retry refused", err)
	}
	for _, mutate := range []func(*InitialHostCommission){
		func(c *InitialHostCommission) { c.BootID = "new-boot" },
		func(c *InitialHostCommission) { c.Scope.PoolID = "second-pool" },
		func(c *InitialHostCommission) { c.Scope.NativeServerKey = "different-key" },
	} {
		other := claim
		mutate(&other)
		if checkHostCommissionSeal(dir, other, false) == nil || checkHostCommissionSeal(dir, other, true) == nil {
			t.Fatal("first scope was replaced", other)
		}
	}
}

func TestWithdrawalCommissionOnlyRelaxesFreeSpace(t *testing.T) {
	cfg, probe, _ := makeSyntheticOnboardingFixture(t)
	if _, err := runHostSetup(t.Context(), cfg, true, probe, true); err != nil {
		t.Fatal(err)
	}
	probe.CheckExt4RW = func(string) (uint64, bool) { return cfg.MinFreeBytes - 1, true }
	if birthHostReady(t.Context(), cfg, probe) == nil {
		t.Fatal("low headroom authorized birth")
	}
	if err := commissionedHostReady(t.Context(), cfg, probe, true); err != nil {
		t.Fatal("low headroom blocked withdrawal", err)
	}
	bad := probe
	bad.CheckExt4RW = func(string) (uint64, bool) { return 0, false }
	if commissionedHostReady(t.Context(), cfg, bad, true) == nil {
		t.Fatal("unknown filesystem accepted")
	}
	bad = probe
	bad.CheckHostBootID = func() string { return "55555555-5555-4555-8555-555555555555" }
	if commissionedHostReady(t.Context(), cfg, bad, true) == nil {
		t.Fatal("changed boot accepted")
	}
	bad = probe
	bad.CheckBPFFS = func(string) bool { return false }
	if commissionedHostReady(t.Context(), cfg, bad, true) == nil {
		t.Fatal("missing host enforcement accepted")
	}
}

func TestCompleteBirthSetupRequiresIndependentLiveChecks(t *testing.T) {
	cfg, probe, _ := makeSyntheticOnboardingFixture(t)
	ctx := t.Context()
	ready := probe.PreflightReadySummary
	probe.PreflightReadySummary = func(string) (bool, string) { return false, "missing" }
	initial, err := runHostSetup(ctx, cfg, true, probe, true)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(cfg.SetupStateFile)
	if r, err := completeBirthSetup(ctx, cfg, true, probe); err == nil || r.Applied {
		t.Fatal(r)
	}
	probe.PreflightReadySummary = ready
	boot := probe.CheckHostBootID
	probe.CheckHostBootID = func() string { return "changed" }
	if _, err := completeBirthSetup(ctx, cfg, true, probe); err == nil {
		t.Fatal("accepted changed boot")
	}
	probe.CheckHostBootID = boot
	if r, err := completeBirthSetup(ctx, cfg, false, probe); err != nil || r.Report.EligibleForSharedScaling || r.Applied {
		t.Fatal(r, err)
	}
	if after, _ := os.ReadFile(cfg.SetupStateFile); string(before) != string(after) {
		t.Fatal("lost birth state")
	}
	for i := range 2 {
		r, err := completeBirthSetup(ctx, cfg, true, probe)
		if err != nil || r.Applied != (i == 0) || r.State.StartedAt != initial.State.StartedAt || !r.Report.EligibleForSharedScaling || birthHostReady(ctx, cfg, probe) != nil {
			t.Fatal(r, err)
		}
	}
}
