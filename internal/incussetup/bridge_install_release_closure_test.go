package incussetup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"
)

func releaseClosureSHA(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func bridgeInstallReleaseFixture(t *testing.T) (BridgeInstallReleaseClosure, VerifiedBridgeDependencyInput, BridgeInstallReleaseClosureTrust, map[string]BridgeInstallReleaseAssetBytes, func(BridgeInstallReleaseClosure) []byte) {
	t.Helper()
	archive := []byte("synthetic archive: intentionally not a deb")
	raw, digest := verifiedBridgeDocument(t, func(d map[string]any) {
		row := d["packages"].([]map[string]any)[0]
		row["sha256"] = releaseClosureSHA(archive)
		row["size"] = len(archive)
	})
	now := verifiedBridgeNow()
	input, err := DecodeVerifiedBridgeDependencyInput(raw, digest, now)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	image := []byte("synthetic protected owner image")
	trust := BridgeInstallReleaseClosureTrust{Reviewer: pub, DPKGVersion: "1.22.22", TargetImageManifestSHA256: releaseClosureSHA(image)}
	statement := BridgeInstallReleaseClosure{Protocol: BridgeInstallReleaseClosureProtocol, Package: "dnsmasq-base", Version: input.Package().Version,
		Architecture: "amd64", VerifiedInputSHA256: input.DocumentSHA256(), TargetImageManifestSHA256: trust.TargetImageManifestSHA256,
		DPKGVersion: trust.DPKGVersion, ExpiresAt: now.Add(time.Minute),
		Triggers: []BridgeInstallReleaseTrigger{{Name: "/usr/share/man", Owner: "fixture-man-db", Architecture: "amd64", Version: "1.0+fixture", PostinstAsset: "trigger-owner"}},
	}
	assets := map[string]BridgeInstallReleaseAssetBytes{}
	add := func(id, role, path string, raw []byte, mode uint32) {
		statement.Assets = append(statement.Assets, BridgeInstallReleaseAsset{Name: id, Role: role, RuntimePath: path, SHA256: releaseClosureSHA(raw), Size: int64(len(raw)), Mode: mode})
		assets[id] = BridgeInstallReleaseAssetBytes{Content: bytes.NewReader(raw), Mode: mode}
	}
	add("deb", "deb_archive", "", archive, 0400)
	add("target-image", "target_image_manifest", "", image, 0400)
	add("control", "binary_control_inventory", "", []byte("fixture binary control summary"), 0400)
	add("postinst", "dnsmasq_postinst", "", []byte("not a shell script: fixture only"), 0500)
	add("dpkg-release", "dpkg_source", "", []byte("fixture Debian source"), 0400)
	add("guard", "dpkg_guard_patch", "", []byte("fixture audited patch"), 0400)
	add("recipe", "build_recipe", "", []byte("fixture recipe"), 0400)
	add("engine", "guarded_dpkg", "", []byte("not an executable: test only"), 0500)
	add("inventory", "runtime_inventory", "", []byte("fixture runtime file names"), 0400)
	add("config", "dpkg_config_policy", "", []byte("fixture no hooks policy"), 0400)
	add("target-policy", "target_state_policy", "", []byte("fixture account and fs policy"), 0400)
	add("interests", "trigger_interest_snapshot", "", []byte("fixture trigger interests"), 0400)
	add("shell", "runtime_binary", "/usr/bin/dash", []byte("synthetic runtime helper"), 0500)
	add("ld", "runtime_library", "/usr/lib/fixture.so", []byte("synthetic shared library"), 0400)
	add("nss", "runtime_config", "/etc/nsswitch.conf", []byte("synthetic local-only service policy"), 0400)
	add("trigger-owner", "trigger_postinst", "/var/lib/dpkg/info/fixture-man-db:amd64.postinst", []byte("synthetic trigger body"), 0500)
	sort.Slice(statement.Assets, func(i, j int) bool { return statement.Assets[i].Name < statement.Assets[j].Name })
	sign := func(s BridgeInstallReleaseClosure) []byte {
		t.Helper()
		encoded, err := json.Marshal(BridgeInstallReleaseClosureEnvelope{Statement: s, Signature: ed25519.Sign(priv, s.SigningBytes())})
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	return statement, input, trust, assets, sign
}

func TestBridgeInstallReleaseClosureExactOfflineInventory(t *testing.T) {
	statement, input, trust, assets, sign := bridgeInstallReleaseFixture(t)
	raw := sign(statement)
	got, err := VerifyBridgeInstallReleaseClosure(t.Context(), raw, input, trust, assets, verifiedBridgeNow())
	if err != nil || got.ManifestSHA256() != releaseClosureSHA(raw) || got.InputSHA256() != input.DocumentSHA256() || got.AssetCount() != len(assets) || got.TriggerCount() != 1 {
		t.Fatalf("valid fixture withheld: %#v %v", got, err)
	}
	for _, mutation := range []func(*BridgeInstallReleaseClosure){
		func(s *BridgeInstallReleaseClosure) { s.VerifiedInputSHA256 = strings.Repeat("b", 64) },
		func(s *BridgeInstallReleaseClosure) { s.DPKGVersion = "1.22.23" },
		func(s *BridgeInstallReleaseClosure) { s.Triggers[0].Owner = "replacement-handler" },
		func(s *BridgeInstallReleaseClosure) { s.Triggers = append(s.Triggers, s.Triggers[0]) },
		func(s *BridgeInstallReleaseClosure) { s.Triggers = []BridgeInstallReleaseTrigger{} },
		func(s *BridgeInstallReleaseClosure) { s.Assets[0].Role = "unsupported_runtime" },
		func(s *BridgeInstallReleaseClosure) { s.Assets[0].RuntimePath = "/ambient/plt" },
		func(s *BridgeInstallReleaseClosure) { s.Assets[1].Mode = 04755 },
		func(s *BridgeInstallReleaseClosure) { s.Assets[0], s.Assets[1] = s.Assets[1], s.Assets[0] },
		func(s *BridgeInstallReleaseClosure) { s.ExpiresAt = verifiedBridgeNow() },
	} {
		copy := statement
		copy.Triggers = append([]BridgeInstallReleaseTrigger{}, statement.Triggers...)
		copy.Assets = append([]BridgeInstallReleaseAsset{}, statement.Assets...)
		mutation(&copy)
		got, err := VerifyBridgeInstallReleaseClosure(t.Context(), sign(copy), input, trust, assets, verifiedBridgeNow())
		if err == nil || got.ManifestSHA256() != "" {
			t.Fatalf("accepted drift: %#v", copy)
		}
	}
	for _, changed := range [][]byte{append(bytes.Clone(raw), '\n'), bytes.Replace(raw, []byte(`"protocol":`), []byte(`"protocol":"duplicate","protocol":`), 1), bytes.Replace(raw, []byte(`"amd64"`), []byte(`"arm64"`), 1)} {
		if _, err := VerifyBridgeInstallReleaseClosure(t.Context(), changed, input, trust, assets, verifiedBridgeNow()); err == nil {
			t.Fatal("accepted altered wire")
		}
	}
}

func TestBridgeInstallReleaseClosureMeasuresEachExactByteAndMode(t *testing.T) {
	statement, input, trust, assets, sign := bridgeInstallReleaseFixture(t)
	raw := sign(statement)
	original := assets["shell"]
	for _, change := range []BridgeInstallReleaseAssetBytes{
		{Content: bytes.NewReader([]byte("synthetic runtime helpeX")), Mode: original.Mode},
		{Content: bytes.NewReader([]byte("synthetic runtime helperx")), Mode: original.Mode},
		{Content: bytes.NewReader([]byte("synthetic runtime helpe")), Mode: original.Mode},
		{Content: original.Content, Mode: 0777},
	} {
		assets["shell"] = change
		if _, err := VerifyBridgeInstallReleaseClosure(t.Context(), raw, input, trust, assets, verifiedBridgeNow()); err == nil {
			t.Fatal("accepted different asset")
		}
	}
	assets["shell"] = original
	assets["unreviewed"] = original
	if _, err := VerifyBridgeInstallReleaseClosure(t.Context(), raw, input, trust, assets, verifiedBridgeNow()); err == nil {
		t.Fatal("accepted unmanifested asset")
	}
	delete(assets, "unreviewed")
	rest := trust
	rest.Reviewer, _, _ = ed25519.GenerateKey(rand.Reader)
	if _, err := VerifyBridgeInstallReleaseClosure(t.Context(), raw, input, rest, assets, verifiedBridgeNow()); err == nil {
		t.Fatal("accepted untrusted signer")
	}
}
