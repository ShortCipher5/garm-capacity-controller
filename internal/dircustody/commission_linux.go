//go:build linux

package dircustody

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// Only the three allocation-specific live preflights may be outstanding
// during *birth-only* commissioning. Their links must still be installed in
// the reviewed configuration, and attachment verifies all three authorities.
func eligibleForHostBirth(report OnboardingReport) bool {
	for _, reason := range report.MissingItems {
		switch reason {
		case "custodian_preflight_not_ready", "exclusion_authority_preflight_not_ready", "generation_fence_preflight_not_ready":
		default:
			return false
		}
	}
	return len(report.Checks) > 0 && report.CoexistenceStatus == "verified"
}
func birthHostReady(ctx context.Context, cfg OnboardingConfig, probe OnboardingProbe) error {
	return commissionedHostReady(ctx, cfg, probe, false)
}

func commissionedHostReady(ctx context.Context, cfg OnboardingConfig, probe OnboardingProbe, withdrawal bool) error {
	if ctx == nil || ctx.Err() != nil || cfg.SetupStateFile == "" || !cfg.RequireCleanSetupRecord {
		return ErrHeld
	}
	raw, err := probe.ReadFile(cfg.SetupStateFile)
	var st SetupState
	if err != nil || json.Unmarshal(raw, &st) != nil || (st.Status != "commissioned_for_birth" && st.Status != "completed") || st.FailureReason != "" || st.ConfigSHA256 != cfg.Digest() || st.Host != cfg.Host || st.HostMode != cfg.HostMode || st.BootID == "" || probe.CheckHostBootID == nil || st.BootID != probe.CheckHostBootID() {
		return ErrHeld
	}
	cfg.RequireCleanSetupRecord = false
	cfg.SetupStateFile = ""
	report := checkHostOnboarding(ctx, cfg, probe)
	// A withdrawal consumes no new backing space. Preserve the independent
	// filesystem and host checks, including the configured positive floor.
	if withdrawal && cfg.MinFreeBytes > 0 {
		report.MissingItems = slices.DeleteFunc(report.MissingItems, func(item string) bool { return item == "insufficient_storage_headroom" })
	}
	if !eligibleForHostBirth(report) {
		return ErrHeld
	}
	for path, snapshot := range report.PreservedExistingPools {
		if st.PreservedPoolsSnapshot[path] != snapshot {
			return ErrHeld
		}
	}
	for path, snapshot := range report.PreservedBootMounts {
		if st.PreservedMountsSnapshot[path] != snapshot {
			return ErrHeld
		}
	}
	return nil
}

type InitialHostCommission struct {
	Scope        dircommission.Scope `json:"scope"`
	BootID       string              `json:"boot_id"`
	ServerSPKI   string              `json:"commission_server_spki"`
	ObserverLeaf string              `json:"observer_leaf"`
}

// VerifyHostCommission retains the immutable first scope under the root-owned
// ext4 host journal. The resulting proof cannot create a runnable route.
func VerifyHostCommission(ctx context.Context, root string, cfg OnboardingConfig, claim InitialHostCommission) error {
	return verifyCommission(ctx, root, cfg, claim, false)
}

// VerifyWithdrawalCommission permits only cleanup of an existing, sealed
// identity. It cannot initialize a host or authorize allocation.
func VerifyWithdrawalCommission(ctx context.Context, root string, cfg OnboardingConfig, claim InitialHostCommission) error {
	return verifyCommission(ctx, root, cfg, claim, true)
}

func currentCommissionHost(ctx context.Context, root string, cfg OnboardingConfig, claim InitialHostCommission, withdrawal bool) error {
	if os.Geteuid() != 0 || !claim.Scope.Valid() || !validHash(claim.ObserverLeaf) || !validHash(claim.ServerSPKI) || claim.Scope.Host != cfg.Host || claim.Scope.OnboardingSHA256 != cfg.Digest() {
		return ErrHeld
	}
	if managedgarm.ValidateSupervisorFilePath(cfg.SetupStateFile) != nil || managedgarm.ValidateSupervisorFilePath(root) != nil {
		return ErrHeld
	}
	probe, closeMountProbe, err := commissionHostMountProbe(defaultOnboardingProbe())
	if err != nil {
		return err
	}
	defer closeMountProbe()
	probe.ReadFile = func(path string) ([]byte, error) {
		if path == cfg.SetupStateFile {
			return securefiles.Read(path, 65536)
		}
		return os.ReadFile(path)
	}
	if commissionedHostReady(ctx, cfg, probe, withdrawal) != nil || claim.BootID != probe.CheckHostBootID() {
		return ErrHeld
	}
	return nil
}

func verifyCommission(ctx context.Context, root string, cfg OnboardingConfig, claim InitialHostCommission, withdrawal bool) error {
	if currentCommissionHost(ctx, root, cfg, claim, withdrawal) != nil {
		return ErrHeld
	}
	dir, err := lockDirectory(root)
	if err != nil {
		return err
	}
	defer dir.Close()
	return checkHostCommissionSeal(dir, claim, !withdrawal)
}

func checkHostCommissionSeal(dir *os.File, claim InitialHostCommission, initialize bool) error {
	raw, err := readRecord(dir, originalSeal)
	if err == nil {
		_, err = verifyCommissionRecord(dir, claim, raw)
		return err
	}
	if !initialize || !errors.Is(err, errRecordAbsent) {
		return ErrHeld
	}
	if floor, e := hostApproval(claim); e != nil || floor != "" {
		return ErrHeld
	}
	// A missing seal can only initialize a pristine host generation journal.
	entries, err := dir.Readdirnames(-1)
	if err != nil || len(entries) != 0 {
		return ErrHeld
	}
	return writeRecord(dir, originalSeal, canonical(claim))
}

// VerifyInventoryCommission rereads the enrolled boot and the operator's
// original setup record. Unlike first commissioning it cannot create a seal.
func VerifyInventoryCommission(ctx context.Context, cfg OnboardingConfig, claim InitialHostCommission) error {
	if cfg.HostMode != HostModeDedicated || !claim.Scope.Valid() || claim.Scope.Host != cfg.Host || claim.Scope.OnboardingSHA256 != cfg.Digest() || managedgarm.ValidateSupervisorFilePath(cfg.SetupStateFile) != nil {
		return ErrHeld
	}
	probe := defaultOnboardingProbe()
	probe.ReadFile = func(path string) ([]byte, error) {
		if path == cfg.SetupStateFile {
			return securefiles.Read(path, 65536)
		}
		return os.ReadFile(path)
	}
	if claim.BootID != probe.CheckHostBootID() {
		return ErrHeld
	}
	return birthHostReady(ctx, cfg, probe)
}
