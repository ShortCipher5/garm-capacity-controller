package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDisposableCapture(t *testing.T) {
	path := "0::/garmdemo.slice/machine-dir\\x2d" + strings.Repeat("a", 28) + ".scope/guests/test-runner/payload/system.slice"
	if !pathPattern.MatchString(path) || pathPattern.MatchString(strings.Replace(path, "payload", "payload2", 1)) || pathPattern.MatchString(strings.Replace(path, "garmdemo", "system", 1)) {
		t.Fatal("unexpected scope")
	}
	dir := t.TempDir()
	for k, v := range map[string]string{"cpu.max": "75000 100000", "cpu.max.burst": "0", "cpu.stat": "usage_usec 750000\nthrottled_usec 456"} {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if v := measure(dir, 750); v.UsageUS != 750000 || v.ThrottledUS != 456 {
		t.Fatal(v)
	}
	defer func() {
		if recover() != blocked {
			t.Fatal("quota drift accepted")
		}
	}()
	measure(dir, 800)
}
