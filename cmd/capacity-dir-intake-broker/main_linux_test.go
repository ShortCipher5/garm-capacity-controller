//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestIntakeBrokerArgsDefaultOff(t *testing.T) {
	if _, _, _, ok := parseArgs([]string{"serve", "/etc/garm/intake-broker.json"}); ok {
		t.Fatal("serve succeeded without --allow-experimental-dir-intake-broker")
	}
	sub, allow, path, ok := parseArgs([]string{"serve", "--allow-experimental-dir-intake-broker", "/etc/garm/intake-broker.json"})
	if !ok || sub != "serve" || !allow || path != "/etc/garm/intake-broker.json" {
		t.Fatalf("unexpected opt-in parse: %q %v %q %v", sub, allow, path, ok)
	}
	sub, allow, path, ok = parseArgs([]string{"preflight", "/etc/garm/intake-broker.json"})
	if !ok || sub != "preflight" || allow || path != "/etc/garm/intake-broker.json" {
		t.Fatalf("unexpected preflight parse: %q %v %q %v", sub, allow, path, ok)
	}
}

func TestIntakeBrokerPreflightReportsExplicitHolds(t *testing.T) {
	var out bytes.Buffer
	if err := runPreflight(t.Context(), configuration{}, &out); err != nil {
		t.Fatalf("runPreflight failed: %v", err)
	}
	var report preflightReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("invalid preflight json: %v", err)
	}
	if report.Status != "observation_only" {
		t.Fatalf("expected observation_only, got %q", report.Status)
	}
	joined := strings.Join(report.HoldReasons, ",")
	for _, want := range []string{
		"intake_broker_disabled_in_config",
		"mediated_egress_not_commissioned",
		"invalid_broker_enrollment",
		"distinct_role_spki_pins_required",
		"github_completion_verifier_unconfigured",
		"broker_store_unverified",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing hold reason %q in %v", want, report.HoldReasons)
		}
	}
}
