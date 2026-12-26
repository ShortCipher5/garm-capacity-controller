//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"golang.org/x/sys/unix"
)

// CompleteBirthSetup finishes only the host-side onboarding record. It never
// changes writer admission, runs setup again, or issues a custody receipt.
func CompleteBirthSetup(ctx context.Context, cfg OnboardingConfig, apply bool) (SetupResult, error) {
	return completeBirthSetup(ctx, cfg, apply, setupRecordProbe(cfg))
}

func setupRecordProbe(cfg OnboardingConfig) OnboardingProbe {
	probe := defaultOnboardingProbe()
	read := probe.ReadFile
	probe.ReadFile = func(path string) ([]byte, error) {
		if path == cfg.SetupStateFile {
			return securefiles.Read(path, 1<<20)
		}
		return read(path)
	}
	return probe
}

func lockSetupDirectory(path string) (*os.File, error) {
	parent := filepath.Dir(path)
	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrHeld
	}
	d := os.NewFile(uintptr(fd), parent)
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0022 != 0 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		d.Close()
		return nil, ErrHeld
	}
	return d, nil
}

func completeBirthSetup(ctx context.Context, cfg OnboardingConfig, apply bool, probe OnboardingProbe) (SetupResult, error) {
	out := SetupResult{DryRun: !apply, Actions: []string{"Verify original setup, boot, protected mounts and all live preflights", "Complete host setup only. Obtain separate writer rollout approval."}}
	reject := func(reason string) (SetupResult, error) { out.Rejected = reason; return out, ErrHeld }
	path := cfg.SetupStateFile
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || !cfg.RequireCleanSetupRecord {
		return reject("invalid_setup_record")
	}
	dir, err := lockSetupDirectory(path)
	if err != nil {
		return reject("setup_unavailable_or_busy")
	}
	defer dir.Close()
	original, err := probe.ReadFile(path)
	st := &out.State
	if err != nil || json.Unmarshal(original, st) != nil || !bytes.Equal(original, canonical(*st)) || st.StartedAt.IsZero() || st.CompletedAt == nil ||
		st.CompletedAt.Before(st.StartedAt) || st.CompletedAt.After(time.Now()) || !slices.Contains(st.CompletedSteps, "non_runnable_host_prerequisites_verified") {
		return reject("original_birth_record_required")
	}
	out.Report = checkSuccessorOnboarding(ctx, cfg, probe)
	if birthHostReady(ctx, cfg, probe) != nil {
		return reject("birth_identity_or_prerequisites_changed")
	}
	if st.Status == "completed" && out.Report.EligibleForSharedScaling {
		return out, nil
	}
	// Only the status of the original setup may still be pending.
	if st.Status != "commissioned_for_birth" || !slices.Equal(out.Report.MissingItems, []string{"setup_incomplete_or_failed"}) || out.Report.SetupStatus != st.Status {
		return reject("full_onboarding_checks_required")
	}
	if !apply {
		return out, nil
	}
	next := *st
	now := time.Now().UTC()
	next.CompletedAt = &now
	next.Status = "completed"
	next.CompletedSteps = append(slices.Clone(next.CompletedSteps), "all_onboarding_checks_passed")
	f, err := os.CreateTemp(filepath.Dir(path), ".complete-birth-*")
	if err != nil {
		return reject("setup_state_write_failed")
	}
	defer os.Remove(f.Name())
	_, err = f.Write(canonical(next))
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return reject("setup_state_write_failed")
	}
	current, err := probe.ReadFile(path)
	if err != nil || !bytes.Equal(current, original) || ctx.Err() != nil || birthHostReady(ctx, cfg, probe) != nil {
		return reject("setup_changed_review_again")
	}
	recheck := checkSuccessorOnboarding(ctx, cfg, probe)
	if recheck.SetupStatus != st.Status || !slices.Equal(recheck.MissingItems, []string{"setup_incomplete_or_failed"}) || ctx.Err() != nil {
		return reject("setup_changed_review_again")
	}
	if os.Rename(f.Name(), path) != nil {
		return reject("setup_state_commit_failed")
	}
	out.Applied = true
	out.State = next
	out.Report = checkSuccessorOnboarding(ctx, cfg, probe)
	if dir.Sync() != nil || !out.Report.EligibleForSharedScaling || birthHostReady(ctx, cfg, probe) != nil {
		return reject("verify_committed_setup")
	}
	return out, nil
}

// Require the original output of each CLI. A summary, duplicate key, swapped
// report, or a collection spanning different generations cannot pass this gate.
// The operator must separately establish provenance and freshness.
func originalReport(path string, target any) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	raw, err := securefiles.Read(path, 1<<20)
	var compact bytes.Buffer
	return err == nil && json.Compact(&compact, raw) == nil && json.Unmarshal(raw, target) == nil && bytes.Equal(compact.Bytes(), canonical(target))
}

func matchingPreflights(cfg OnboardingConfig) bool {
	var custody struct {
		Status           string                                  `json:"status"`
		EnableCustody    bool                                    `json:"enable_custody"`
		AllocationSHA    string                                  `json:"allocation_sha256,omitempty"`
		PolicyGeneration uint64                                  `json:"policy_generation,omitempty"`
		Platform         *PlatformPreflightReport                `json:"platform,omitempty"`
		Headroom         *remotedisktelemetry.GuardedDirHeadroom `json:"headroom,omitempty"`
		HoldReasons      []string                                `json:"hold_reasons,omitempty"`
	}
	var exclusion struct {
		Status           string                   `json:"status"`
		EnableExclusion  bool                     `json:"enable_exclusion"`
		AllocationSHA256 string                   `json:"allocation_sha256,omitempty"`
		PolicyGeneration uint64                   `json:"policy_generation"`
		PolicySHA256     string                   `json:"policy_sha256,omitempty"`
		Platform         *PlatformPreflightReport `json:"platform,omitempty"`
		FenceVerified    bool                     `json:"fence_verified"`
		HoldReasons      []string                 `json:"hold_reasons,omitempty"`
	}
	var fence struct {
		Status      string                     `json:"status"`
		EnableFence bool                       `json:"enable_fence"`
		Current     *dirfence.GenerationRecord `json:"current,omitempty"`
		HoldReasons []string                   `json:"hold_reasons,omitempty"`
	}

	if !originalReport(cfg.CustodyPreflightPath, &custody) || !originalReport(cfg.ExclusionPreflightPath, &exclusion) || !originalReport(cfg.FencePreflightPath, &fence) {
		return false
	}
	if fence.Status != "ready" || !fence.EnableFence || len(fence.HoldReasons) != 0 || fence.Current == nil || !fence.Current.Valid() || fence.Current.Allocation.Host != cfg.Host {
		return false
	}
	allocation := fence.Current.AllocationSHA256
	if custody.Status != "ready_for_platform_custody" || !custody.EnableCustody || len(custody.HoldReasons) != 0 || custody.AllocationSHA != allocation || custody.PolicyGeneration == 0 || custody.Headroom == nil || custody.Headroom.AllocationSHA256 != allocation || custody.Headroom.ObservedAt.IsZero() || custody.Headroom.ObservedAt.After(time.Now()) {
		return false
	}
	if exclusion.Status != "ready_for_exclusion_authority" || !exclusion.EnableExclusion || !exclusion.FenceVerified || len(exclusion.HoldReasons) != 0 || exclusion.AllocationSHA256 != allocation || exclusion.PolicyGeneration != custody.PolicyGeneration || len(exclusion.PolicySHA256) != 64 {
		return false
	}
	for _, platform := range []*PlatformPreflightReport{custody.Platform, exclusion.Platform} {
		if platform == nil || !platform.Ready || len(platform.HoldReasons) != 0 || platform.PolicySHA256 != exclusion.PolicySHA256 {
			return false
		}
	}
	return true
}

func checkSuccessorOnboarding(ctx context.Context, cfg OnboardingConfig, probe OnboardingProbe) OnboardingReport {
	report := checkHostOnboarding(ctx, cfg, probe)
	if !cfg.RequireCleanSetupRecord {
		return report
	}
	success := ctx != nil && ctx.Err() == nil && cfg.SetupStateFile != "" && matchingPreflights(cfg)
	report.Checks = append(report.Checks, OnboardingCheck{Category: "custody_and_signer", Name: "matching_role_preflights", Passed: success, Remediation: "Collect the original private preflight outputs for one allocation and policy on this host."})
	if !success {
		report.EligibleForSharedScaling = false
		report.MissingItems = append(report.MissingItems, "role_preflights_unverified")
	}
	return report
}
