//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestRenewalRoleFiles(t *testing.T) {
	old, next := strings.Repeat("a", 64), strings.Repeat("b", 64)
	role := "external-client/fixture"
	p := admission.DIRRenewalPlan{Pins: []admission.RenewalPin{{Role: role, Previous: old, Installed: next}}}
	dir := t.TempDir()
	files := roleFiles{Previous: filepath.Join(dir, "original"), Installed: filepath.Join(dir, "candidate")}
	cfg := renewalConfig{Files: map[string]roleFiles{role: files}}
	original := `{"writer":{"server_leaf_fingerprint":"` + old + `","expected_generation":1},"dir_lane_provisioners":["` + old + `"],"repository":17,"workflows":[1,2]}`
	if err := os.WriteFile(files.Previous, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	stage := func(doc string, bind bool) {
		t.Helper()
		if err := os.WriteFile(files.Installed, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		if bind {
			digest := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
			p.InstallationSHA = renewalHash(map[string][2]string{role: {digest(original), digest(doc)}})
		}
	}
	stage(original, true)
	draft := map[string]any{}
	if err := cfg.checkFiles(p, draft); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(draft[role])
	if err != nil {
		t.Fatal(err)
	}
	candidate := string(raw)
	if strings.Count(candidate, next) != 2 || !strings.Contains(candidate, `"expected_generation":2`) {
		t.Fatal("missing nested generation or list substitution")
	}
	stage(candidate, false)
	if cfg.checkFiles(p, nil) == nil {
		t.Fatal("draft hash authorized different files")
	}
	stage(candidate, true)
	if err := cfg.checkFiles(p, nil); err != nil {
		t.Fatal(err)
	}
	for _, altered := range []string{
		strings.Replace(candidate, next, old, 1),
		strings.Replace(candidate, `"repository":17`, `"repository":18`, 1),
		strings.Replace(candidate, "[1,2]", "[2,1]", 1),
		strings.Replace(candidate, `"expected_generation":2`, `"expected_generation":1`, 1),
		strings.Replace(candidate, "{", `{"Repository":17,`, 1),
		candidate + "{}",
	} {
		stage(altered, true)
		if cfg.checkFiles(p, nil) == nil {
			t.Fatal("scope drift or ambiguous document accepted")
		}
	}
}
