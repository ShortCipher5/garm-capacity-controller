//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	if err := runPreflight(t.Context(), configuration{}, failNFT, &out); err != nil {
		t.Fatalf("runPreflight failed: %v", err)
	}
	var report preflightReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("invalid preflight json: %v", err)
	}
	if report.Status != "observation_only" || report.MediationCAVerified || report.MediatedEgressVerified {
		t.Fatalf("expected observation_only with unverified mediation, got %+v", report)
	}
	joined := strings.Join(report.HoldReasons, ",")
	for _, want := range []string{
		"intake_broker_disabled_in_config",
		"mediated_egress_not_commissioned",
		"invalid_broker_enrollment",
		"mediation_ca_unverified",
		"no_direct_path_nftables_unverified",
		"distinct_role_spki_pins_required",
		"github_completion_verifier_unconfigured",
		"broker_store_unverified",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing hold reason %q in %v", want, report.HoldReasons)
		}
	}
}

func TestIntakeBrokerPreflightHoldsSharedCILaneAndVerifiesMediation(t *testing.T) {
	// 1. Arbitrary shared-CI lane MUST report explicit credential-isolation hold!
	sharedCfg := configuration{}
	sharedCfg.Enrollment.WorkflowLane = protectedboot.WorkflowLaneSharedCI
	var out bytes.Buffer
	if err := runPreflight(t.Context(), sharedCfg, func(context.Context, string) ([]byte, error) {
		return nil, errors.New("nft missing")
	}, &out); err != nil {
		t.Fatal(err)
	}
	var rep preflightReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rep.HoldReasons, ","), "arbitrary_workflows_require_listener_worker_credential_isolation") {
		t.Fatalf("missing shared-CI credential-isolation hold in %v", rep.HoldReasons)
	}

	// 2. Real Name-Constrained CA + exact compiled nftables JSON verifies both mediation gates!
	root, err := os.MkdirTemp(".", ".intake-broker-preflight-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	root, err = filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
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
		Enrollment: dirintake.BrokerEnrollment{
			MediationCASHA256:  caSHA,
			NoDirectPathEgress: egress,
		},
	}
	out.Reset()
	if err := runPreflight(t.Context(), cfg, func(context.Context, string) ([]byte, error) {
		return goodNFT, nil
	}, &out); err != nil {
		t.Fatal(err)
	}
	var rep2 preflightReport
	if err := json.Unmarshal(out.Bytes(), &rep2); err != nil {
		t.Fatal(err)
	}
	if !rep2.MediationCAVerified || !rep2.MediatedEgressVerified {
		t.Fatalf("expected mediation CA and egress verified, got %+v", rep2)
	}

	// Mismatched ProxyListen vs NoDirectPathEgress MUST fail closed!
	cfg.ProxyListen = "10.200.1.1:9444"
	out.Reset()
	if err := runPreflight(t.Context(), cfg, func(context.Context, string) ([]byte, error) {
		return goodNFT, nil
	}, &out); err != nil {
		t.Fatal(err)
	}
	var rep3 preflightReport
	if err := json.Unmarshal(out.Bytes(), &rep3); err != nil {
		t.Fatal(err)
	}
	if rep3.MediatedEgressVerified {
		t.Fatal("mismatched ProxyListen vs NoDirectPathEgress was accepted")
	}
}
