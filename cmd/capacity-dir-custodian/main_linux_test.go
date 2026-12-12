//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseArgsDefaultOff(t *testing.T) {
	sub, allow, cfg, ok := parseArgs([]string{"serve", "/etc/garm/custodian.json"})
	if !ok || sub != "serve" || allow || cfg != "/etc/garm/custodian.json" {
		t.Fatalf("unexpected default serve parse: sub=%q allow=%v cfg=%q ok=%v", sub, allow, cfg, ok)
	}
	sub, allow, cfg, ok = parseArgs([]string{"serve", "--allow-experimental-dir-platform-custody", "/etc/garm/custodian.json"})
	if !ok || sub != "serve" || !allow || cfg != "/etc/garm/custodian.json" {
		t.Fatalf("unexpected opt-in serve parse: sub=%q allow=%v cfg=%q ok=%v", sub, allow, cfg, ok)
	}
	sub, allow, cfg, ok = parseArgs([]string{"preflight", "/etc/garm/custodian.json"})
	if !ok || sub != "preflight" || allow || cfg != "/etc/garm/custodian.json" {
		t.Fatalf("unexpected preflight parse: sub=%q allow=%v cfg=%q ok=%v", sub, allow, cfg, ok)
	}
	if _, _, _, ok := parseArgs([]string{"provision", "--allow-experimental-dir-platform-custody", "/etc/garm/custodian.json"}); ok {
		t.Fatal("provision accepted serve opt-in flag")
	}
}

func TestPreflightReportsExplicitHoldReasons(t *testing.T) {
	var out bytes.Buffer
	err := runPreflight(t.Context(), configuration{}, &out)
	if err != nil {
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
	for _, want := range []string{"custody_disabled_in_config", "allocation_probe_unverified", "platform_enforcement_unconfigured"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected hold reason %q in %v", want, report.HoldReasons)
		}
	}
}
