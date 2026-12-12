//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

func TestIntakeBrokerArgsDefaultOff(t *testing.T) {
	if _, _, _, ok := parseArgs([]string{"serve", "/etc/garm/intake-broker.json"}); ok {
		t.Fatal("serve succeeded without --allow-experimental-dir-intake-broker")
	}
	sub, allow, path, ok := parseArgs([]string{"serve", "--allow-experimental-dir-intake-broker", "/etc/garm/intake-broker.json"})
	if !ok || sub != "serve" || !allow || path != "/etc/garm/intake-broker.json" {
		t.Fatalf("unexpected opt-in parse: %q %v %q %v", sub, allow, path, ok)
	}
	for _, wantSub := range []string{"preflight", "provision", "provision-ca"} {
		sub, allow, path, ok = parseArgs([]string{wantSub, "/etc/garm/intake-broker.json"})
		if !ok || sub != wantSub || allow || path != "/etc/garm/intake-broker.json" {
			t.Fatalf("unexpected %s parse: %q %v %q %v", wantSub, sub, allow, path, ok)
		}
	}
}

func TestIntakeBrokerPreflightReportsExplicitHolds(t *testing.T) {
	var out bytes.Buffer
	failNFT := func(context.Context, string) ([]byte, error) {
		return nil, errors.New("nft missing")
	}
	if err := runPreflight(t.Context(), configuration{}, failNFT, nil, &out); err != nil {
		t.Fatalf("runPreflight failed: %v", err)
	}
	var report preflightReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("invalid preflight json: %v", err)
	}
	if report.Status != "observation_only" || report.MediationCAVerified || report.EgressSnapshotHealthy ||
		report.RegistrationEligible || report.RuntimeEligible {
		t.Fatalf("expected observation_only with unverified mediation & eligibility, got %+v", report)
	}
	joined := strings.Join(report.HoldReasons, ",")
	for _, want := range []string{
		"intake_broker_disabled_in_config",
		"mediated_egress_not_commissioned",
		"invalid_broker_enrollment",
		"mediation_ca_unverified",
		"independent_egress_continuity_authority_unconfigured",
		"distinct_role_spki_pins_required",
		"github_completion_verifier_unconfigured",
		"broker_store_unverified",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing hold reason %q in %v", want, report.HoldReasons)
		}
	}
}

func TestIntakeBrokerPreflightHoldsSharedCILaneOldVersionAndChecksEligibility(t *testing.T) {
	failNFT := func(context.Context, string) ([]byte, error) {
		return nil, errors.New("nft missing")
	}

	// 1. Arbitrary shared-CI lane MUST report explicit credential-isolation hold!
	sharedCfg := configuration{}
	sharedCfg.Enrollment.WorkflowLane = protectedboot.WorkflowLaneSharedCI
	var out bytes.Buffer
	if err := runPreflight(t.Context(), sharedCfg, failNFT, nil, &out); err != nil {
		t.Fatal(err)
	}
	var rep preflightReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rep.HoldReasons, ","), "arbitrary_workflows_require_listener_worker_credential_isolation") {
		t.Fatalf("missing shared-CI credential-isolation hold in %v", rep.HoldReasons)
	}

	// 2. Deprecated/unknown runner release (e.g. 2.321.0) MUST hold with unapproved_runner_release!
	oldCfg := configuration{}
	oldCfg.Enrollment.WorkflowLane = protectedboot.WorkflowLaneControlledTest
	oldCfg.Enrollment.AllowedWorkflowIDs = []int64{40}
	oldCfg.Enrollment.RunnerRelease = "2.321.0"
	oldCfg.Enrollment.RunnerArch = "x64"
	oldCfg.Enrollment.ProtocolProfile = protectedboot.PinnedRunnerProtocolProfilePrefix + "2.321.0"
	out.Reset()
	if err := runPreflight(t.Context(), oldCfg, failNFT, nil, &out); err != nil {
		t.Fatal(err)
	}
	var repOld preflightReport
	if err := json.Unmarshal(out.Bytes(), &repOld); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(repOld.HoldReasons, ","), "unapproved_runner_release") {
		t.Fatalf("missing unapproved_runner_release hold in %v", repOld.HoldReasons)
	}

	// 3. Real Name-Constrained CA + exact compiled nftables JSON + GitHub eligibility checks!
	root := t.TempDir()
	certPEM, keyPEM, caSHA, err := dirintake.GenerateMediationCA("runner-test-a", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(root, "broker-ca.pem")
	keyPath := filepath.Join(root, "broker-ca.key")
	if err := writeExclusiveFile(certPath, certPEM, 0444); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusiveFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	egress := &dirintake.MediatedEgressSpec{
		TableName:      "garm_dir_egress_a",
		GuestInterface: "veth_dir_a",
		GuestIP:        "10.200.1.2",
		HostTransitIP:  "10.200.1.1",
		BrokerPort:     9443,
	}
	objs, err := dirintake.CompileNoDirectPathNFTables(*egress)
	if err != nil {
		t.Fatal(err)
	}
	goodNFT, _ := json.Marshal(map[string]any{"nftables": objs})

	cfg := configuration{
		ProxyListen:         "10.200.1.1:9443",
		MediationCACertFile: certPath,
		MediationCAKeyFile:  keyPath,
		GitHubConfig:        "/etc/garm-dir/github-reader.json",
		GitHubRepository:    demandobserver.CIHealthRepositoryPin{GarmID: "repo-a", GitHubID: 30},
		Enrollment: dirintake.BrokerEnrollment{
			RunnerRelease:       protectedboot.PinnedRunnerRelease,
			RunnerArch:          "x64",
			RunnerArchiveSHA256: protectedboot.PinnedRunnerArchiveSHA256LinuxX64,
			ProtocolProfile:     protectedboot.PinnedRunnerProtocolProfile,
			WorkflowLane:        protectedboot.WorkflowLaneControlledTest,
			AllowedWorkflowIDs:  []int64{40},
			MediationCASHA256:   caSHA,
			NoDirectPathEgress:  egress,
		},
	}

	// Eligible GitHub check -> MediationCAVerified, EgressSnapshotHealthy, RegistrationEligible, RuntimeEligible, InventoryComplete all true, LiveAssignmentCertified always false!
	okElig := func(context.Context, configuration) (demandrepair.RunnerEligibilityReport, error) {
		return demandrepair.RunnerEligibilityReport{
			RepositoryID:            30,
			GitHubServedRelease:     protectedboot.PinnedRunnerRelease,
			RegistrationEligible:    true,
			RuntimeEligible:         true,
			InventoryComplete:       true,
			LiveAssignmentCertified: false,
			ActiveWorkflowIDs:       []int64{40},
		}, nil
	}
	readNFT := func(context.Context, string) ([]byte, error) { return goodNFT, nil }

	// Make the ancestor explicitly untrusted, including when the tests run
	// as root under a traversable scratch directory.
	privateDir := filepath.Dir(keyPath)
	if err := os.Chmod(privateDir, 0770); err != nil {
		t.Fatal(err)
	}
	_, pathErr := loadMediationCAFromConfig(cfg)
	if err := os.Chmod(privateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if pathErr == nil {
		t.Fatal("production loader accepted a group-writable ancestor")
	}
	loadFixtureCA := func(c configuration) (*dirintake.MediationCA, error) {
		if c.MediationCACertFile != certPath || c.MediationCAKeyFile != keyPath {
			return nil, errors.New("unexpected mediation fixture path")
		}
		return readPinnedMediationCA(c)
	}
	out.Reset()
	if err := preflightWithMediationLoader(t.Context(), cfg, readNFT, okElig, loadFixtureCA, &out); err != nil {
		t.Fatal(err)
	}
	var rep2 preflightReport
	if err := json.Unmarshal(out.Bytes(), &rep2); err != nil {
		t.Fatal(err)
	}
	if !rep2.MediationCAVerified || !rep2.EgressSnapshotHealthy || !rep2.RegistrationEligible || !rep2.RuntimeEligible || !rep2.InventoryComplete || rep2.LiveAssignmentCertified || rep2.GitHubServedRelease != protectedboot.PinnedRunnerRelease {
		t.Fatalf("expected mediation + eligibility verified with LiveAssignmentCertified=false, got %+v", rep2)
	}

	// Requiring continuity without the independent authority holds even with a healthy sampled policy.
	contMissing := cfg
	contMissing.Enrollment.RequireContinuity = true
	out.Reset()
	if err := preflightWithMediationLoader(t.Context(), contMissing, readNFT, okElig, loadFixtureCA, &out); err != nil {
		t.Fatal(err)
	}
	var repCont preflightReport
	if err := json.Unmarshal(out.Bytes(), &repCont); err != nil {
		t.Fatal(err)
	}
	if !repCont.ContinuityRequired || !repCont.EgressSnapshotHealthy || repCont.ContinuityConfigured || !strings.Contains(strings.Join(repCont.HoldReasons, ","), "independent_egress_continuity_authority_unconfigured") {
		t.Fatalf("missing independent continuity authority did not hold: %+v", repCont)
	}

	wrongPin := cfg
	wrongPin.Enrollment.MediationCASHA256 = strings.Repeat("0", 64)
	out.Reset()
	if err := preflightWithMediationLoader(t.Context(), wrongPin, readNFT, okElig, loadFixtureCA, &out); err != nil {
		t.Fatal(err)
	}
	var unverified preflightReport
	if err := json.Unmarshal(out.Bytes(), &unverified); err != nil {
		t.Fatal(err)
	}
	if unverified.MediationCAVerified || !strings.Contains(strings.Join(unverified.HoldReasons, ","), "mediation_ca_unverified") {
		t.Fatalf("mismatched mediation digest did not hold: %+v", unverified)
	}

	// Unaccepted runner release on GitHub -> holds explicitly!
	badElig := func(context.Context, configuration) (demandrepair.RunnerEligibilityReport, error) {
		return demandrepair.RunnerEligibilityReport{
			RepositoryID:         30,
			GitHubServedRelease:  "2.399.0",
			RegistrationEligible: false,
			RuntimeEligible:      false,
			HoldReasons:          []string{"runner_release_not_accepted_by_github"},
		}, demandrepair.ErrObservation
	}
	out.Reset()
	if err := preflightWithMediationLoader(t.Context(), cfg, readNFT, badElig, loadFixtureCA, &out); err != nil {
		t.Fatal(err)
	}
	var rep3 preflightReport
	if err := json.Unmarshal(out.Bytes(), &rep3); err != nil {
		t.Fatal(err)
	}
	if rep3.RegistrationEligible || rep3.RuntimeEligible || !strings.Contains(strings.Join(rep3.HoldReasons, ","), "runner_release_not_accepted_by_github") {
		t.Fatalf("expected runner_release_not_accepted_by_github hold, got %+v", rep3)
	}

	// Mismatched ProxyListen vs NoDirectPathEgress MUST fail closed!
	cfg.ProxyListen = "10.200.1.1:9444"
	out.Reset()
	if err := preflightWithMediationLoader(t.Context(), cfg, readNFT, okElig, loadFixtureCA, &out); err != nil {
		t.Fatal(err)
	}
	var rep4 preflightReport
	if err := json.Unmarshal(out.Bytes(), &rep4); err != nil {
		t.Fatal(err)
	}
	if rep4.EgressSnapshotHealthy {
		t.Fatal("mismatched ProxyListen vs NoDirectPathEgress was accepted")
	}
}

func TestIntakeBrokerTemplateUsesOnlyContinuityReadCredentials(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/guarded-dir/config/dir-intake-broker.json.template")
	if err != nil {
		t.Fatal(err)
	}
	// The shipped template carries fill-in placeholders (bare numeric/object
	// markers and quoted hex tokens). Operators and renderdisposable fill them
	// before deployment; this decoder check substitutes every placeholder with
	// null so the strict decoder validates the template's real key set.
	filled := regexp.MustCompile(`"<[A-Za-z0-9-]+>"`).ReplaceAll(raw, []byte("null"))
	filled = regexp.MustCompile(`<[A-Za-z0-9-]+>`).ReplaceAll(filled, []byte("null"))
	dec := json.NewDecoder(bytes.NewReader(filled))
	dec.DisallowUnknownFields()
	var cfg configuration
	if err := dec.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.EnableIntakeBroker || !cfg.Enrollment.RequireContinuity || cfg.ContinuityAuthority == nil ||
		cfg.ContinuityAuthority.TLS.Key == "" || cfg.ContinuityAuthority.TLS.Key == cfg.AuthorityTLS.Key {
		t.Fatal("broker template must be default-off and use separate read credentials")
	}
	legacy := json.NewDecoder(strings.NewReader(`{"continuity_signing_seed_file":"legacy.seed"}`))
	legacy.DisallowUnknownFields()
	if err := legacy.Decode(&configuration{}); err == nil {
		t.Fatal("broker accepted a continuity signing seed")
	}
}
