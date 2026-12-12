//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestFenceArgsDefaultOff(t *testing.T) {
	if _, _, _, ok := parseArgs([]string{"serve", "/etc/garm/fence.json"}); ok {
		t.Fatal("serve succeeded without explicit --allow-experimental-dir-fence opt-in")
	}
	sub, allow, path, ok := parseArgs([]string{"serve", "--allow-experimental-dir-fence", "/etc/garm/fence.json"})
	if !ok || sub != "serve" || !allow || path != "/etc/garm/fence.json" {
		t.Fatalf("unexpected opt-in parse: %q %v %q %v", sub, allow, path, ok)
	}
	sub, allow, path, ok = parseArgs([]string{"preflight", "/etc/garm/fence.json"})
	if !ok || sub != "preflight" || allow || path != "/etc/garm/fence.json" {
		t.Fatalf("unexpected preflight parse: %q %v %q %v", sub, allow, path, ok)
	}
}

func TestFencePreflightHoldReasons(t *testing.T) {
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
	for _, want := range []string{"fence_disabled_in_config", "distinct_role_spki_pins_required", "fence_store_unverified"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing hold reason %q in %v", want, report.HoldReasons)
		}
	}
}
