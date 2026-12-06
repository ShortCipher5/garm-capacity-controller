//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"golang.org/x/crypto/ssh"
)

func tier2BridgeKeyFixture(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func tier2BridgeConfigFixture(t *testing.T) (tier2BridgePrivateConfig, string, time.Time, func(tier2BridgePrivateConfig)) {
	t.Helper()
	// Open relative to the checkout under protected ancestors. Standard /tmp
	// is intentionally not an admissible config location for this loader.
	root := os.Getenv("GARM_TIER2_SYNTHETIC_CONFIG_DIR")
	if root == "" {
		var err error
		root, err = os.UserHomeDir()
		if err != nil || root == "/" {
			t.Skip("no protected location for synthetic owner-only files")
		}
		for d := root; ; d = filepath.Dir(d) {
			info, err := os.Lstat(d)
			if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
				t.Skip("home path is not a protected synthetic location")
			}
			if d == "/" {
				break
			}
		}
	}

	dir, err := os.MkdirTemp(root, "tier2-config-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	now := time.Date(2026, 12, 3, 6, 30, 0, 0, time.UTC)
	write := func(name string, raw []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hostPub, _ := tier2BridgeKeyFixture(t)
	adminPub, _ := tier2BridgeKeyFixture(t)
	host, _ := ssh.NewPublicKey(hostPub)
	admin, _ := ssh.NewPublicKey(adminPub)
	clientPub, clientKey := tier2BridgeKeyFixture(t)
	witnessPub, _ := tier2BridgeKeyFixture(t)
	_, approvalKey := tier2BridgeKeyFixture(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, clientPub, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	archive := []byte("deb fixture, not runnable package bytes")
	doc, err := json.Marshal(map[string]any{
		"schema": "incus-bridge-dependency-input/v1", "architecture": "amd64", "snapshot": "2026-12-03T00:00:00Z", "reference_time": "2026-12-03T00:05:00Z", "release_date": "2026-12-01T00:00:00Z", "valid_until": nil,
		"verified_signer_fingerprints": []string{strings.Repeat("A", 40), strings.Repeat("B", 40)},
		"packages":                     []incussetup.VerifiedBridgePackage{{Name: "dnsmasq-base", Version: "2.91-1+deb13u2", Architecture: "amd64", Filename: "pool/main/d/dnsmasq/dnsmasq-base_2.91-1+deb13u2_amd64.deb", Size: int64(len(archive)), SHA256: tier2BridgeDigest(archive), Suite: "trixie", ReleaseSHA256: strings.Repeat("1", 64), IndexSHA256: strings.Repeat("2", 64)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	config := tier2BridgePrivateConfig{TargetID: "one", Target: incussetup.Target{Address: "10.23.10.8", Port: 22, User: "fixture", HostKey: string(ssh.MarshalAuthorizedKey(host)), AdminFingerprint: ssh.FingerprintSHA256(admin)}, TargetMachineIDSHA256: strings.Repeat("3", 64), Endpoint: "10.23.10.8:9443",
		ServerLeafSHA256: strings.Repeat("4", 64), ClientCertificateFile: write("client.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})), ClientKeyFile: write("client.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
		InputFile: write("input.json", doc), InputSHA256: tier2BridgeDigest(doc), ArchiveFile: write("archive.deb", archive),
		WitnessPublicKey: witnessPub, WitnessSourceCommit: strings.Repeat("5", 40), WitnessArtifactSHA256: strings.Repeat("6", 64), WitnessIsolationSHA256: incussetup.BridgePrerequisiteWorkerIsolationSHA256(), WitnessExpiresAt: now.Add(time.Hour),
		ApprovalKeyFile: write("approve.key", approvalKey), InstallerSHA256: strings.Repeat("7", 64), InstallerIsolationSHA256: incussetup.BridgePrerequisiteInstallIsolationSHA256()}
	put := func(c tier2BridgePrivateConfig) {
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		write("bridge.json", raw)
	}
	put(config)
	return config, filepath.Join(dir, "bridge.json"), now, put
}

func TestTier2BridgeDefaultOffAndStrictPrivateConfig(t *testing.T) {
	if b, err := loadTier2BridgeBackend(""); b != nil || err != nil {
		t.Fatalf("absent opt-in did not stay off: %v", err)
	}
	for _, raw := range []string{
		`{"target_id":"a","target_id":"b"}`,
		`{"target_id":"a","TARGET_ID":"b"}`,
		`{"target":{"host_key":"a","HOST_KEY":"b"}}`,
		`{"archive_file":"x","arbitrary_command":"foo"}`,
		`{"target_id":"a"} {}`,
	} {
		if decodeTier2BridgeConfig([]byte(raw), new(tier2BridgePrivateConfig)) {
			t.Fatalf("accepted %s", raw)
		}
	}
	if _, err := loadTier2BridgeBackend("relative.json"); err == nil {
		t.Fatal("relative file accepted")
	}
	if _, err := loadTier2BridgeBackend(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing opt-in file accepted")
	}
}

func TestTier2BridgeProtectedLoaderRejectsDriftAndKeepsPhysicalBinding(t *testing.T) {
	config, path, now, put := tier2BridgeConfigFixture(t)
	uid := uint32(os.Geteuid())
	original, err := loadTier2BridgeBackendAt(path, now, uid)
	if err != nil || original == nil || original.TargetID() != "one" || !original.MatchesTarget(config.Target) || original.ReviewInput().DocumentSHA256() != config.InputSHA256 {
		t.Fatalf("qualified fixture withheld: %v", err)
	}
	changed := config
	changed.Target.Port++
	changed.Endpoint = "10.23.10.8:9444"
	changed.ServerLeafSHA256 = strings.Repeat("8", 64)
	changed.InstallerSHA256 = strings.Repeat("9", 64)
	put(changed)
	rotated, err := loadTier2BridgeBackendAt(path, now, uid)
	if err != nil || rotated.Binding() != original.Binding() || rotated.MatchesTarget(config.Target) {
		t.Fatalf("rotation erased physical custody or accepted replaced route: %v", err)
	}
	changed.TargetMachineIDSHA256 = strings.Repeat("a", 64)
	put(changed)
	other, err := loadTier2BridgeBackendAt(path, now, uid)
	if err != nil || other.Binding() == original.Binding() {
		t.Fatalf("foreign machine shared original journal: %v", err)
	}

	for _, mut := range []func(*tier2BridgePrivateConfig){
		func(c *tier2BridgePrivateConfig) { c.Endpoint = "198.51.100.10:443" },
		func(c *tier2BridgePrivateConfig) { c.ServerLeafSHA256 = strings.Repeat("0", 64) },
		func(c *tier2BridgePrivateConfig) { c.WitnessExpiresAt = now },
		func(c *tier2BridgePrivateConfig) { c.InstallerIsolationSHA256 = strings.Repeat("a", 64) },
		func(c *tier2BridgePrivateConfig) { c.InputSHA256 = strings.Repeat("a", 64) },
		func(c *tier2BridgePrivateConfig) {
			raw, _ := os.ReadFile(c.ApprovalKeyFile)
			c.WitnessPublicKey = ed25519.PrivateKey(raw).Public().(ed25519.PublicKey)
		},
	} {
		c := config
		mut(&c)
		put(c)
		if b, err := loadTier2BridgeBackendAt(path, now, uid); b != nil || err == nil {
			t.Fatalf("trusted mismatched config")
		}
	}
	put(config)
	raw, err := os.ReadFile(config.ArchiveFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.ArchiveFile, bytes.Repeat([]byte("x"), len(raw)), 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := loadTier2BridgeBackendAt(path, now, uid); b != nil || err == nil {
		t.Fatal("same-size archive replacement accepted")
	}
	if _, err := original.Inspect(context.Background(), changed.Target, incussetup.BridgeDependencyReview{}, now); err == nil {
		t.Fatal("foreign SSH review accepted")
	}
}

func TestTier2BridgeProtectedFileRefusesAliasesAndSharedPermissions(t *testing.T) {
	config, _, _, _ := tier2BridgeConfigFixture(t)
	dir := filepath.Dir(config.ArchiveFile)
	uid := uint32(os.Geteuid())
	if _, err := readTier2BridgeFile(config.ApprovalKeyFile, 64, uid, nil); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(config.ApprovalKeyFile, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readTier2BridgeFile(link, 64, uid, nil); err == nil {
		t.Fatal("accepted symlink")
	}
	hard := filepath.Join(dir, "hard")
	if err := os.Link(config.ApprovalKeyFile, hard); err != nil {
		t.Fatal(err)
	}
	if _, err := readTier2BridgeFile(config.ApprovalKeyFile, 64, uid, nil); err == nil {
		t.Fatal("accepted hardlink")
	}
	if err := os.Remove(hard); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(config.ApprovalKeyFile, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := readTier2BridgeFile(config.ApprovalKeyFile, 64, uid, nil); err == nil {
		t.Fatal("accepted group-read")
	}
}

func TestTier2BridgeReceiptNeverContactsChangedMachine(t *testing.T) {
	machine := strings.Repeat("a", 64)
	calls := 0
	backend := tier2BridgeBackend{config: tier2BridgePrivateConfig{TargetMachineIDSHA256: machine},
		exchange: func(_ context.Context, _ string, _ tls.Certificate, _ string, r incussetup.BridgeTargetRequest) (incussetup.BridgeTargetResponse, error) {
			calls++
			if r.Method != "receipt" || r.Approval.Statement.MachineIDSHA256 != machine {
				t.Fatalf("unexpected original-approval exchange: %+v", r)
			}
			return incussetup.BridgeTargetResponse{Status: "ok", Result: &incussetup.BridgePrerequisiteApplyResult{}}, nil
		}}
	approval := incussetup.BridgePrerequisiteApplyApproval{Statement: incussetup.BridgePrerequisiteApplyStatement{
		MachineIDSHA256: strings.Repeat("b", 64),
	}}
	if _, err := backend.Receipt(t.Context(), approval); err == nil || calls != 0 {
		t.Fatalf("changed machine approached worker: calls=%d err=%v", calls, err)
	}
	approval.Statement.MachineIDSHA256 = machine
	if _, err := backend.Receipt(t.Context(), approval); err != nil || calls != 1 {
		t.Fatalf("exact original machine receipt was not routed: calls=%d err=%v", calls, err)
	}
}
