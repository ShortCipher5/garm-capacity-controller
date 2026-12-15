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

	"golang.org/x/sys/unix"
)

// CompleteBirthSetup finishes only the host-side onboarding record. It never
// changes writer admission, runs setup again, or issues a custody receipt.
func CompleteBirthSetup(ctx context.Context, cfg OnboardingConfig, apply bool) (SetupResult, error) {
	return completeBirthSetup(ctx, cfg, apply, defaultOnboardingProbe())
}

func lockSetupDirectory(path string) (*os.File, error) {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, ErrHeld
	}
	if unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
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
	if err != nil || json.Unmarshal(original, st) != nil || st.CompletedAt == nil || !slices.Contains(st.CompletedSteps, "non_runnable_host_prerequisites_verified") {
		return reject("original_birth_record_required")
	}
	out.Report = checkHostOnboarding(ctx, cfg, probe)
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
	if err != nil || !bytes.Equal(current, original) || ctx.Err() != nil {
		return reject("setup_changed_review_again")
	}
	if os.Rename(f.Name(), path) != nil {
		return reject("setup_state_commit_failed")
	}
	out.Applied = true
	out.State = next
	out.Report = checkHostOnboarding(ctx, cfg, probe)
	if dir.Sync() != nil || !out.Report.EligibleForSharedScaling || birthHostReady(ctx, cfg, probe) != nil {
		return reject("verify_committed_setup")
	}
	return out, nil
}
