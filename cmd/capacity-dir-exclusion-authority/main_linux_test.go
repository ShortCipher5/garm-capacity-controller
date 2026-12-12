//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
)

func TestParseArgsAndDefaultOffGuard(t *testing.T) {
	if sub, allow, path, ok := parseArgs([]string{"preflight", "/etc/garm-dir/excl.json"}); !ok || sub != "preflight" || allow || path != "/etc/garm-dir/excl.json" {
		t.Fatalf("unexpected preflight parse: %q %v %q %v", sub, allow, path, ok)
	}
	if sub, allow, path, ok := parseArgs([]string{"serve", "/etc/garm-dir/excl.json"}); !ok || sub != "serve" || allow || path != "/etc/garm-dir/excl.json" {
		t.Fatalf("unexpected serve default-off parse: %q %v %q %v", sub, allow, path, ok)
	}
	if sub, allow, path, ok := parseArgs([]string{"serve", "--allow-experimental-dir-exclusion", "/etc/garm-dir/excl.json"}); !ok || sub != "serve" || !allow || path != "/etc/garm-dir/excl.json" {
		t.Fatalf("unexpected serve opt-in parse: %q %v %q %v", sub, allow, path, ok)
	}
	if _, _, _, ok := parseArgs([]string{"serve", "--unknown", "/etc/garm-dir/excl.json"}); ok {
		t.Fatal("accepted unknown flag")
	}

	// Default-off serve must refuse even when config enable_exclusion=true without CLI opt-in.
	if err := serve(t.Context(), configuration{EnableExclusion: true}, false); !errors.Is(err, dircustody.ErrHeld) {
		t.Fatalf("serve without opt-in must hold, got %v", err)
	}
	// Preflight reports clear hold reasons when disabled/unconfigured.
	var buf bytes.Buffer
	if err := runPreflight(t.Context(), configuration{}, &buf); err != nil {
		t.Fatalf("runPreflight failed: %v", err)
	}
	var report preflightReport
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal preflight report: %v", err)
	}
	if report.Status != "observation_only" || len(report.HoldReasons) == 0 {
		t.Fatalf("expected observation_only with hold reasons, got %+v", report)
	}
}
