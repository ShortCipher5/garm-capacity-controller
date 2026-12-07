package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"golang.org/x/crypto/ssh"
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

func TestCleanIssuanceBindsControllerTargetAndProtectedPair(t *testing.T) {
	now := time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)
	pin := func(s string) string { return strings.Repeat(s, 64) }
	key := func(seed byte) string {
		k, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(seed), 32))).Public())
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")
	}
	b := incussetup.CleanBaseline{ProfileSHA256: pin("1"), ImageSHA256: pin("2"),
		InspectionSHA256: pin("3"), RecipeSHA256: incussetup.RecipeHash(), MachineIDSHA256: pin("4"),
		BootID: "704c99fe-b941-4ab5-8255-8563e6eac2d6", IncusPackageVersion: "6.0.4+deb13u1",
		DNSMasqPackageVersion: "2.91-1+deb13u2", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	receipt := map[string]string{
		"schema": "garm-tier2-clean-instance-issuance/v1", "target_id": "clean-1", "ssh_host_key": key(1),
		"instance_id": "instance-1", "artifact_receipt_sha256": pin("5"), "launch_review_sha256": pin("6"),
		"profile_sha256": b.ProfileSHA256, "image_sha256": b.ImageSHA256, "inspection_sha256": b.InspectionSHA256,
		"recipe_sha256": b.RecipeSHA256, "machine_id_sha256": b.MachineIDSHA256, "boot_id": b.BootID,
		"incus_version": b.IncusPackageVersion, "dnsmasq_base_version": b.DNSMasqPackageVersion,
		"issued_at": b.IssuedAt.Format(time.RFC3339), "expires_at": b.ExpiresAt.Format(time.RFC3339),
	}
	base := t.TempDir()
	source := incusSetupCleanBaselineSource{File: filepath.Join(base, "baseline"), HostReceiptFile: filepath.Join(base, "host")}
	marshal := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	hash := func(raw []byte) string { d := sha256.Sum256(raw); return hex.EncodeToString(d[:]) }
	write := func(file string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	publishFixture := func(raw []byte) {
		b.HostProvisionSHA256 = hash(raw)
		write(source.HostReceiptFile, raw)
		baseline := marshal(b)
		write(source.File, baseline)
		source.SHA256 = hash(baseline)
	}
	raw := append(marshal(receipt), '\n')
	publishFixture(raw)
	target := incussetup.Target{HostKey: key(1)}
	got, err := source.loadFor(now, "clean-1", target)
	if err != nil || got != b {
		t.Fatalf("typed receipt refused: %v", err)
	}
	for _, tc := range []struct {
		name, id, key string
		now           time.Time
	}{
		{"target", "clean-2", key(1), now}, {"ssh", "clean-1", key(2), now}, {"expiry", "clean-1", key(1), b.ExpiresAt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := source.loadFor(tc.now, tc.id, incussetup.Target{HostKey: tc.key}); err == nil {
				t.Fatal("wrong scope accepted")
			}
		})
	}
	if err := os.Remove(source.HostReceiptFile); err != nil {
		t.Fatal(err)
	}
	if !source.configuredFor("clean-1") {
		t.Fatal("temporary receipt unavailability invalidated static target configuration")
	}
	if _, err := source.loadFor(now, "clean-1", target); err == nil {
		t.Fatal("missing receipt authorized a configured target")
	}
	write(source.HostReceiptFile, []byte("changed"))
	if _, err := source.loadFor(now, "clean-1", target); err == nil {
		t.Fatal("withdrawn receipt accepted")
	}
	for _, malformed := range [][]byte{raw[:len(raw)-1], append([]byte(" "), raw...), append([]byte(`{"target_id":"clean-1",`), raw[1:]...)} {
		publishFixture(malformed)
		if _, err := source.loadFor(now, "clean-1", target); err == nil {
			t.Fatal("re-pinned ambiguous receipt accepted")
		}
	}
	publishFixture(raw)
	if err := os.Chmod(source.HostReceiptFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := source.loadFor(now, "clean-1", target); err == nil {
		t.Fatal("unprotected copy accepted")
	}
}
