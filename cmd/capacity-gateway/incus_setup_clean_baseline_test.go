package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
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

func TestCleanBaselineEnrollmentGuardAndAnchorWithdrawOnReceiptLoss(t *testing.T) {
	ctx := context.Background()
	store := managementStore(t)
	if err := store.InitializeIncusSetup(ctx); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "clean-client"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, clientTemplate, clientPub, clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientKeyDER, err := x509.MarshalPKCS8PrivateKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(base, "client.crt")
	keyPath := filepath.Join(base, "client.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientKeyDER}), 0600); err != nil {
		t.Fatal(err)
	}

	daemonTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "clean-daemon"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	daemonDER, err := x509.CreateCertificate(rand.Reader, daemonTemplate, daemonTemplate, pub, priv)
	if err != nil {
		t.Fatal(err)
	}

	const targetID = "clean-1"
	const profileID = "clean-prof"
	const listen = "10.22.0.5:8443"
	hostKeyText := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())))
	pin := func(ch string) string { return strings.Repeat(ch, 64) }
	b := incussetup.CleanBaseline{
		ProfileSHA256: pin("1"), ImageSHA256: pin("2"), InspectionSHA256: pin("3"),
		RecipeSHA256: incussetup.RecipeHash(), MachineIDSHA256: pin("4"),
		BootID: "704c99fe-b941-4ab5-8255-8563e6eac2d6", IncusPackageVersion: "6.0.4-1",
		DNSMasqPackageVersion: "2.91-1", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
	}
	receipt := map[string]string{
		"schema": "garm-tier2-clean-instance-issuance/v1", "target_id": targetID, "ssh_host_key": hostKeyText,
		"instance_id": "inst-clean-1", "artifact_receipt_sha256": pin("5"), "launch_review_sha256": pin("6"),
		"profile_sha256": b.ProfileSHA256, "image_sha256": b.ImageSHA256, "inspection_sha256": b.InspectionSHA256,
		"recipe_sha256": b.RecipeSHA256, "machine_id_sha256": b.MachineIDSHA256, "boot_id": b.BootID,
		"incus_version": b.IncusPackageVersion, "dnsmasq_base_version": b.DNSMasqPackageVersion,
		"issued_at": b.IssuedAt.Format(time.RFC3339), "expires_at": b.ExpiresAt.Format(time.RFC3339),
	}
	receiptRaw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receiptRaw = append(receiptRaw, '\n')
	receiptHash := sha256.Sum256(receiptRaw)
	b.HostProvisionSHA256 = hex.EncodeToString(receiptHash[:])
	baselineRaw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	baselineHash := sha256.Sum256(baselineRaw)

	baselinePath := filepath.Join(base, "clean-baseline.json")
	receiptPath := filepath.Join(base, "host-receipt.json")
	if err := os.WriteFile(baselinePath, baselineRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(receiptPath, receiptRaw, 0600); err != nil {
		t.Fatal(err)
	}

	target := incussetup.Target{
		Address: "10.22.0.5", Port: 22, User: "bootstrap",
		HostKey:          hostKeyText,
		AdminFingerprint: ssh.FingerprintSHA256(hostSigner.PublicKey()),
	}
	cfg := &adminConfiguration{
		EnableIncusSetup: true,
		IncusOnboarding: &onboardingConfiguration{
			Profiles: map[string]onboardingProfileConfiguration{
				profileID: {
					TrustFromSetup: targetID,
					Endpoint:       "https://" + listen,
					Project:        "setup-clean",
					TLS:            securefiles.TLSFiles{Certificate: certPath, Key: keyPath},
				},
			},
		},
		IncusSetup: &incusSetupConfiguration{
			Targets: map[string]incusSetupEntry{
				targetID: {
					Profile: profileID,
					Target:  target,
					Bootstrap: &incusSetupBootstrap{
						Project:               "setup-clean",
						Listen:                listen,
						ClientCertificateFile: certPath,
					},
					CleanBaseline: &incusSetupCleanBaselineSource{
						File:            baselinePath,
						SHA256:          hex.EncodeToString(baselineHash[:]),
						HostReceiptFile: receiptPath,
					},
				},
			},
		},
	}

	anchor, err := setupProfileAnchor(cfg, profileID, cfg.IncusOnboarding.Profiles[profileID], store)
	if err != nil {
		t.Fatalf("setupProfileAnchor failed: %v", err)
	}
	guard := buildCleanBaselineEnrollmentGuard(cfg, store)
	if guard == nil {
		t.Fatal("expected clean baseline enrollment guard")
	}

	review := admission.DiscoveryReview{Profile: profileID}
	// Before verified setup anchor exists, guard refuses enrollment.
	if err := guard(ctx, review); err == nil {
		t.Fatal("guard allowed enrollment before verified setup anchor")
	}
	digest := pin("9")
	if err := store.BeginIncusSetup(ctx, targetID, digest); err != nil {
		t.Fatal(err)
	}
	if err := store.FinishIncusSetupAnchor(ctx, targetID, digest, anchor.binding, daemonDER); err != nil {
		t.Fatal(err)
	}
	// With valid receipt and verified anchor, guard permits enrollment and anchor opens.
	if err := guard(ctx, review); err != nil {
		t.Fatalf("guard refused valid clean baseline enrollment: %v", err)
	}
	if obs, closeFn, err := anchor.Open(ctx); err != nil {
		t.Fatalf("anchor.Open refused valid clean baseline: %v", err)
	} else {
		_ = obs
		closeFn()
	}
	// Withdrawing the receipt immediately blocks both anchor.Open and enrollment guard.
	if err := os.Remove(receiptPath); err != nil {
		t.Fatal(err)
	}
	if err := guard(ctx, review); err == nil {
		t.Fatal("guard allowed enrollment after clean baseline receipt withdrawal")
	}
	if _, _, err := anchor.Open(ctx); err == nil {
		t.Fatal("anchor.Open succeeded after clean baseline receipt withdrawal")
	}
	// Unrelated profiles are unaffected by the clean-baseline guard.
	if err := guard(ctx, admission.DiscoveryReview{Profile: "other-profile"}); err != nil {
		t.Fatalf("guard blocked unrelated profile: %v", err)
	}
}
