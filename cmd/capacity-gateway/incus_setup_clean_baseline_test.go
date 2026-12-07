package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

func TestCleanBaselineLoadsOnlyPinnedCanonicalProtectedReceipt(t *testing.T) {
	now := time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)
	want := incussetup.CleanBaseline{
		ProfileSHA256: strings.Repeat("1", 64), ImageSHA256: strings.Repeat("2", 64),
		InspectionSHA256: strings.Repeat("3", 64), RecipeSHA256: incussetup.RecipeHash(),
		HostProvisionSHA256: strings.Repeat("4", 64), MachineIDSHA256: strings.Repeat("5", 64),
		BootID: "704c99fe-b941-4ab5-8255-8563e6eac2d6", IncusPackageVersion: "6.0.4+deb13u1",
		DNSMasqPackageVersion: "2.91-1+deb13u2", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
	}
	file := filepath.Join(t.TempDir(), "baseline.json")
	write := func(raw []byte) incusSetupCleanBaselineSource {
		t.Helper()
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(raw)
		return incusSetupCleanBaselineSource{File: file, SHA256: hex.EncodeToString(h[:])}
	}
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	source := write(raw)
	if got, err := source.load(now); err != nil || got != want {
		t.Fatalf("canonical independently pinned receipt refused: %v", err)
	}
	if _, err := source.load(want.ExpiresAt); err == nil {
		t.Fatal("expired receipt accepted at expiry")
	}
	for _, appendix := range []string{`,"unknown_profile":true}`, `,"image_sha256":"` + want.ImageSHA256 + `"}`} {
		alternate := write([]byte(string(raw[:len(raw)-1]) + appendix))
		if _, err := alternate.load(now); err == nil {
			t.Fatal("pinned noncanonical JSON accepted")
		}
		if _, err := source.load(now); err == nil {
			t.Fatal("changed receipt ignored same old expected hash")
		}
	}
	source = write(raw)
	link := filepath.Join(filepath.Dir(file), "linked.json")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	source.File = link
	if _, err := source.load(now); err == nil {
		t.Fatal("symlink receipt accepted")
	}
	source.File = file
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := source.load(now); err == nil {
		t.Fatal("unprotected receipt accepted")
	}
}
