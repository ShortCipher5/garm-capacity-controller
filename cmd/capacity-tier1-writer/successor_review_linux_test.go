//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
)

func TestReviewSuccessorOffline(t *testing.T) {
	root := t.TempDir()
	write := func(name string, value any) string {
		raw, err := json.Marshal(value)
		path := filepath.Join(root, name)
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			t.Fatal(name)
		}
		return path
	}
	const host = "host-a"
	cfg := fixtureGuardedDirServeConfig()
	d := &cfg.GuardedDir[0]
	d.LaneTemplateOnly = true
	d.InitialCommissioning = &dircommission.ReaderConfig{}
	proposed := write("proposed", cfg)
	h := cfg.GuardedDirRollout.AdmittedHosts[host]
	h.Eligible, h.Commissioned, h.ProspectiveBirth = false, false, true
	cfg.GuardedDirRollout.AdmittedHosts[host] = h
	before := write("current", cfg)
	report := dircustody.OnboardingReport{Host: host, HostMode: h.HostMode, ConfigSHA256: h.OnboardingConfigSHA256, SetupStatus: "completed", CoexistenceStatus: "verified", EligibleForSharedScaling: true}
	for _, name := range []string{"custodian_preflight", "exclusion_authority_preflight", "generation_fence_preflight", "setup_state_completed"} {
		report.Checks = append(report.Checks, dircustody.OnboardingCheck{Name: name, Passed: true})
	}
	review := func() error {
		var out bytes.Buffer
		err := run(t.Context(), []string{"review-successor", "--current", before, "--proposed", proposed, "--host", host, "--onboarding-report", write("report", report)}, &out, &out)
		if err == nil && (!bytes.Contains(out.Bytes(), []byte("scope_compared")) || bytes.Contains(out.Bytes(), []byte(cfg.Database))) {
			t.Fatal(out.String())
		}
		return err
	}
	if err := review(); err != nil {
		t.Fatal(err)
	}
	decision := write("decision", "disposable observation only")
	args := []string{"review-successor", "--current", before, "--proposed", proposed, "--host", host, "--onboarding-report", write("report", report), "--decision-record", decision}
	var receipt bytes.Buffer
	if err := run(t.Context(), args, &receipt, &receipt); err != nil {
		t.Fatal(err)
	}
	saved := write("saved", json.RawMessage(receipt.Bytes()))
	resume := func(path string) (string, error) {
		var result bytes.Buffer
		err := run(t.Context(), append(args, "--resume-review", saved, "--config-copy", path), &result, &result)
		if bytes.Contains(result.Bytes(), []byte("disposable observation")) {
			t.Fatal("disclosed decision contents")
		}
		var view successorReview
		if err == nil && (json.Unmarshal(result.Bytes(), &view) != nil || view.Applied) {
			t.Fatal(result.String())
		}
		return view.Readback, err
	}
	for path, want := range map[string]string{before: "original_file", proposed: "proposed_file"} {
		if got, err := resume(path); err != nil || got != want {
			t.Fatal(got, err)
		}
	}
	if _, err := resume(write("other", "different")); err == nil {
		t.Fatal("accepted third version")
	}
	write("decision", "superseded")
	if _, err := resume(proposed); err == nil {
		t.Fatal("accepted changed decision")
	}
	report.Checks[0].Passed = false
	if review() == nil {
		t.Fatal("failed preflight")
	}
	report.Checks[0].Passed = true
	cfg.Database = "changed"
	write("current", cfg)
	if review() == nil {
		t.Fatal("unrelated change")
	}
}
