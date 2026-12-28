package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func TestRenderedGenerationOwnerUnit(t *testing.T) {
	out := t.TempDir()
	cmd := exec.Command("go", "run", "../../deploy/guarded-dir/renderdisposable", "--out", out, "--templates", "../../deploy/guarded-dir/config")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v", b, err)
	}
	for _, host := range []string{"disposable-host-a", "disposable-host-b"} {
		base := filepath.Join(out, "hosts", host)
		raw, err := os.ReadFile(filepath.Join(base, "roles", "owner", "owner-lanes.json"))
		var c dirOwnerConfiguration
		if err != nil || gatewayrpc.Decode(bytes.NewReader(raw), &c) != nil || !generationOwnerShape(c) || c.EnableDirOwner {
			t.Fatal("invalid generated capsule configuration", err)
		}
		path := "/etc/garm-dir-owner/owner-lanes.json"
		unit, err := dirOwnerUnit(c, path)
		if err != nil || !strings.Contains(unit, "\nCapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH\n") || !strings.Contains(unit, "\nAppArmorProfile=garm-dir-capsule-owner\n") || !strings.Contains(unit, "--dir-owner-config="+path+"\n") || strings.Contains(unit, "Delegate=") || strings.Contains(unit, "CAP_SYS_ADMIN") || strings.Contains(unit, "[Install]") {
			t.Fatal("capsule confinement", err)
		}
		raw, err = os.ReadFile(filepath.Join(base, "dir-onboard-lanes.json"))
		var on dircustody.OnboardingConfig
		if err != nil || json.Unmarshal(raw, &on) != nil {
			t.Fatal("onboarding recipe")
		}
		found := false
		for _, req := range on.RequiredUnitOrdering {
			if filepath.Base(req.UnitPath) == "garm-dir-owner.service" {
				found = true
				if ok, why := dircustody.CheckUnitOrdering(unit, req); !ok {
					t.Fatal(why)
				}
			}
		}
		if !found {
			t.Fatal("missing onboarding constraint")
		}
		if _, err := dirOwnerUnit(c, path+"%i"); err == nil {
			t.Fatal("accepted specifier")
		}
		bad := c
		bad.Paths.BackingDirectory = "/backing"
		if _, err := dirOwnerUnit(bad, path); err == nil {
			t.Fatal("mixed custody")
		}
		bad = c
		bad.CapsuleAttachment = nil
		if _, err := dirOwnerUnit(bad, path); err == nil {
			t.Fatal("legacy fallback")
		}
		if root := os.Getenv("GARM_TEST_SYSTEMD_ROOT"); root != "" {
			name := "/etc/systemd/system/garm-dir-owner.service"
			if err := os.WriteFile(filepath.Join(root, name), []byte(unit), 0600); err != nil {
				t.Fatal(err)
			}
			if b, err := exec.Command("systemd-analyze", "--root="+root, "verify", name).CombinedOutput(); err != nil {
				t.Fatalf("%s %v", b, err)
			}
		}
	}
}
