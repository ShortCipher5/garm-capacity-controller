package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStock022DefaultWrapperDispatched(t *testing.T) {
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(stock022Template))); got != "eee312e965c6b346cf261a79504a5848733b72ef3698902db61026584ed038ac" {
		t.Fatal("default v0.2.2 upstream template source changed")
	}
	f, _, backend, _ := facadeFixture(t)
	issueFacadeStockGrant(t, f, stockAuthority())
	b := bootstrap("runner-a", "pool-a")
	wrapper := expectedStock022Wrapper(b)
	b.ExtraSpecs, _ = json.Marshal(map[string][]byte{"runner_install_template": append(append([]byte(nil), wrapper...), '\n')})
	if _, err := f.CreateStockProvider(context.Background(), b, stockAuthority()); err == nil || backend.calls.Load() != 0 {
		t.Fatal("changed wrapper accepted")
	}
	b.ExtraSpecs, _ = json.Marshal(map[string][]byte{"runner_install_template": wrapper})
	n, m, err := normalizeStockBootstrap(b)
	if err != nil || m != stock022Mode {
		t.Fatal("upstream default wrapper rejected")
	}
	var e struct {
		Script []byte `json:"runner_install_template"`
	}
	if json.Unmarshal(n.ExtraSpecs, &e) != nil || !bytes.Equal(e.Script, []byte(safeStock022Wrapper(b))) {
		t.Fatal("not using server-owned wrapper")
	}
	if _, err = f.CreateStockProvider(context.Background(), b, stockAuthority()); err != nil || backend.calls.Load() != 1 {
		t.Fatalf("v0.2.2 bootstrap failed: %v", err)
	}
}

// Run only the normalized first-party script, offline with a fake curl.
// Failure must signal the correct callback without sending response bodies.
func TestStock022InstallAndFailureCallbacks(t *testing.T) {
	b := bootstrap("runner-a", "pool-a")
	for _, tc := range []struct {
		code, url, expected string
		failure             bool
	}{
		{"200", "https://example.invalid/callback", "", false}, {"404", "https://example.invalid/callback/", "https://example.invalid/callback/status", true}, {"204", "https://example.invalid/callback/status/", "https://example.invalid/callback/status", true}, {"transport", "https://example.invalid/callback/status", "https://example.invalid/callback/status", true},
	} {
		dir := t.TempDir()
		b.CallbackURL = tc.url
		const fake = `#!/bin/bash
set -e
case "${!#}" in
 */install-script/)
	while [[ "$1" != -o ]]; do shift; done
	printf '#!/bin/bash\ntouch "$OUT/success"\n' > "$2"
	if [[ "$CODE" == transport ]]; then exit 7; fi
	printf %s "$CODE";;
 */status)
	printf '%s\n' "${!#}" > "$OUT/callback"
	for arg in "$@"; do if [[ "$arg" == '{"status":"failed","message":"failed to fetch install script"}' ]]; then exit 0; fi; done
	touch "$OUT/bad-payload";;
 *) exit 11;;
esac
`
		if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(fake), 0700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "-c", safeStock022Wrapper(b))
		cmd.Env = []string{"CODE=" + tc.code, "OUT=" + dir, "PATH=" + dir + ":/usr/bin:/bin", "TMPDIR=" + dir}
		output, err := cmd.CombinedOutput()
		_, success := os.Stat(filepath.Join(dir, "success"))
		callback, ce := os.ReadFile(filepath.Join(dir, "callback"))
		_, bad := os.Stat(filepath.Join(dir, "bad-payload"))
		if (err != nil) != tc.failure || (success != nil) != tc.failure || (ce == nil) != tc.failure || strings.TrimSpace(string(callback)) != tc.expected || !os.IsNotExist(bad) || bytes.Contains(output, []byte(b.InstanceToken)) {
			t.Errorf("code %s: unexpected execution, callback or secret trace", tc.code)
		}
	}
}
