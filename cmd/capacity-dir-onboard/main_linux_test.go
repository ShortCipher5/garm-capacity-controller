//go:build linux

package main

import "testing"

func TestParseArgsOnboard(t *testing.T) {
	if sub, apply, path, ok := parseArgs([]string{"check", "/etc/garm-dir/onboard.json"}); !ok || sub != "check" || apply || path != "/etc/garm-dir/onboard.json" {
		t.Fatalf("unexpected check parse: %q %v %q %v", sub, apply, path, ok)
	}
	if sub, apply, path, ok := parseArgs([]string{"setup", "/etc/garm-dir/onboard.json"}); !ok || sub != "setup" || apply || path != "/etc/garm-dir/onboard.json" {
		t.Fatalf("unexpected setup dry-run parse: %q %v %q %v", sub, apply, path, ok)
	}
	if sub, apply, path, ok := parseArgs([]string{"setup", "--apply", "/etc/garm-dir/onboard.json"}); !ok || sub != "setup" || !apply || path != "/etc/garm-dir/onboard.json" {
		t.Fatalf("unexpected setup apply parse: %q %v %q %v", sub, apply, path, ok)
	}
	if _, _, _, ok := parseArgs([]string{"check", "--apply", "/etc/garm-dir/onboard.json"}); ok {
		t.Fatal("check must not accept --apply")
	}
}
