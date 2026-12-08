package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"golang.org/x/crypto/ssh"
)

func TestIncusSetupRejectsAliasedHostPinsAndOtherRoles(t *testing.T) {
	a := registrationStartupFixture(t)
	files := a.NativeRegistration.AdminCredentialFiles
	key, err := sshinventory.PrivateKeyFiles(files)(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	_, hp, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hp)
	if err != nil {
		t.Fatal(err)
	}
	tok := filepath.Join(t.TempDir(), "setup-token")
	if err := os.WriteFile(tok, []byte(strings.Repeat("9", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	entry := incusSetupEntry{Target: incussetup.Target{Address: "192.0.2.1", Port: 22, User: "setup", HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(host.PublicKey()))), AdminFingerprint: ssh.FingerprintSHA256(key.PublicKey())}, Alias: "admin"}
	a.IncusSetup = &incusSetupConfiguration{TokenFile: tok, Credentials: files, Targets: map[string]incusSetupEntry{"target-one": entry}}
	if targets, _, err := loadIncusSetup(a); err != nil || len(targets) != 1 {
		t.Fatal("valid offline configuration", err)
	}
	for _, driver := range []string{"", "dir", "zfs"} {
		withIntent := entry
		withIntent.StoragePreflightDriver = driver
		a.IncusSetup.Targets["target-one"] = withIntent
		if targets, _, err := loadIncusSetup(a); err != nil || targets["target-one"].StoragePreflightDriver != driver ||
			targets["target-one"].ObserveMonitor != nil {
			t.Fatalf("read-only intent %q not preserved, or monitor magically commissioned: %v", driver, err)
		}
	}
	invalid := entry
	invalid.StoragePreflightDriver = "/dev/example"
	a.IncusSetup.Targets["target-one"] = invalid
	if _, _, err := loadIncusSetup(a); err == nil {
		t.Fatal("device path accepted as diagnostic storage intent")
	}
	a.IncusSetup.Targets["target-one"] = entry
	other := entry
	other.Target.HostKey += " comment"
	other.Target.Address = "192.0.2.2"
	a.IncusSetup.Targets["target-two"] = other
	if _, _, err := loadIncusSetup(a); err == nil {
		t.Fatal("same pinned host used under two target IDs")
	}
	delete(a.IncusSetup.Targets, "target-two")
	entry.Target.User = "garm-inventory"
	a.IncusSetup.Targets["target-one"] = entry
	if _, _, err := loadIncusSetup(a); err == nil {
		t.Fatal("restricted polling account elevated")
	}
	entry.Target.User = "setup"
	a.IncusSetup.Targets["target-one"] = entry
	a.IncusSetup.TokenFile = a.NativeRegistration.PlanningTokenFile
	if _, _, err := loadIncusSetup(a); err == nil {
		t.Fatal("planning credential authorizes host installation")
	}
}

func TestIncusSetupBridgeEvidenceImportsOnlyExactDeploymentPin(t *testing.T) {
	now := time.Date(2026, 12, 3, 6, 30, 0, 0, time.UTC)
	raw := []byte(fmt.Sprintf(`{"schema":"incus-bridge-dependency-input/v1","architecture":"amd64",
		"snapshot":"2026-12-03T00:00:00Z","reference_time":"2026-12-03T00:05:00Z",
		"release_date":"2026-12-01T00:00:00Z","valid_until":"2026-12-03T06:31:00Z",
		"verified_signer_fingerprints":["%s","%s"],"packages":[{"name":"dnsmasq-base",
		"version":"2.91-1+deb13u2","architecture":"amd64","size":40,"suite":"trixie",
		"filename":"pool/main/d/dnsmasq/dnsmasq-base_2.91-1+deb13u2_amd64.deb",
		"sha256":"%s","release_sha256":"%s","index_sha256":"%s"}]}`,
		strings.Repeat("A", 40), strings.Repeat("B", 40), strings.Repeat("4", 64), strings.Repeat("1", 64), strings.Repeat("2", 64)))
	path := filepath.Join(t.TempDir(), "evidence")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(raw))
	spec := &incusSetupBridgeEvidence{DocumentFile: path, DocumentSHA256: pin}
	if in, ok := loadIncusSetupBridgeEvidence(spec, now); !ok || in.DocumentSHA256() != pin || in.Package().Name != "dnsmasq-base" {
		t.Fatal("exact configured evidence not loaded")
	}
	link := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []*incusSetupBridgeEvidence{
		nil, {DocumentFile: path, DocumentSHA256: strings.Repeat("f", 64)},
		{DocumentFile: link, DocumentSHA256: pin}, {DocumentFile: "relative/evidence", DocumentSHA256: pin},
	} {
		if in, ok := loadIncusSetupBridgeEvidence(invalid, now); ok || in.DocumentSHA256() != "" {
			t.Fatal("unqualified source produced evidence")
		}
	}
	if _, ok := loadIncusSetupBridgeEvidence(spec, now.Add(time.Minute)); ok {
		t.Fatal("expired source produced evidence")
	}
}

func TestIncusSetupLegacyPreparedDiagnosticFlagMountsNoProbe(t *testing.T) {
	a := registrationStartupFixture(t)
	a.EnableIncusSetup = true
	files := a.NativeRegistration.AdminCredentialFiles
	admin, err := sshinventory.PrivateKeyFiles(files)(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	f := testsupport.Identity(t, "synthetic-prepared")
	raw, err := os.ReadFile(f.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	var tlsFixture struct{ TLS securefiles.TLSFiles }
	if err := json.Unmarshal(raw, &tlsFixture); err != nil {
		t.Fatal(err)
	}
	tlsFixture.TLS.CA = ""
	const id, profile, listen = "target-one", "profile-one", "192.168.1.5:8443"
	scratch := t.TempDir()
	tokenFile := filepath.Join(scratch, "setup-token")
	if err := os.WriteFile(tokenFile, []byte(strings.Repeat("9", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	entry := incusSetupEntry{
		Target: incussetup.Target{Address: "192.0.2.1", Port: 22, User: "setup",
			HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(host.PublicKey()))), AdminFingerprint: ssh.FingerprintSHA256(admin.PublicKey())},
		Alias: "admin", Profile: profile, StoragePreflightDriver: "dir",
		Bootstrap: &incusSetupBootstrap{Project: "runners", Listen: listen, ClientCertificateFile: tlsFixture.TLS.Certificate},
		// The prepared profile is otherwise eligible for startup wiring. Its
		// live receipts need not be read to prove the legacy flag mounts no probe.
		CleanBaseline: &incusSetupCleanBaselineSource{File: filepath.Join(scratch, "baseline"), HostReceiptFile: filepath.Join(scratch, "receipt"), SHA256: strings.Repeat("a", 64)},
	}
	a.IncusSetup = &incusSetupConfiguration{TokenFile: tokenFile, Credentials: files,
		Targets: map[string]incusSetupEntry{id: entry}}
	a.IncusOnboarding = &onboardingConfiguration{Profiles: map[string]onboardingProfileConfiguration{
		profile: {TrustFromSetup: id, Endpoint: "https://" + listen, Project: "runners",
			VerifiedServerName: "prepared.example.test", TLS: tlsFixture.TLS},
	}}
	store := managementStore(t)
	for _, enabled := range []bool{false, true} {
		entry.PreparedConfiguredDiagnostics = enabled
		a.IncusSetup.Targets[id] = entry
		targets, _, err := loadIncusSetupWithStore(a, store)
		if err != nil {
			t.Fatalf("legacy flag %t broke offline startup: %v", enabled, err)
		}
		target, ok := targets[id]
		if !ok || target.ObservePreparedConfigured != nil || target.ObserveMonitor != nil {
			t.Fatalf("legacy flag %t mounted an uncommissioned callback", enabled)
		}
		// The ordinary inspection and connector verification still exist.
		// No callback is invoked: the whole startup fixture is offline.
		if target.Execute == nil || target.VerifyRoute == nil || target.CleanBaselineReview == nil {
			t.Fatalf("legacy flag %t disabled ordinary setup/inspection", enabled)
		}
	}
}
