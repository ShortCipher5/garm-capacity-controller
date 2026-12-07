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
	"os/exec"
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

func TestCleanHandoffPythonOutputsLoadVerbatimInGatewayAndGuardRejectsDaemonSPKIDrift(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	handoffScript, err := filepath.Abs(filepath.Join("..", "..", "deploy", "runtime", "tier2-clean-bootstrap", "handoff", "handoff.py"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(handoffScript); err != nil {
		t.Fatalf("handoff.py missing: %v", err)
	}

	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	bundleDir := filepath.Join(base, "bundle")
	ctrlDir := filepath.Join(base, "controller")
	hostDir := filepath.Join(base, "host")
	for _, d := range []string{bundleDir, ctrlDir, hostDir} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	hostKeyLine := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(sshPub)), "\n")
	now := time.Now().UTC().Truncate(time.Second)
	observedAt := now.Add(-2 * time.Minute).Format(time.RFC3339)
	issuedAt := now.Add(-1 * time.Minute).Format(time.RFC3339)
	expiresAt := now.Add(2 * time.Hour).Format(time.RFC3339)

	pyDriver := `
import datetime as dt, hashlib, json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).parent))
import handoff

bundle = Path(sys.argv[2])
ctrl = Path(sys.argv[3])
host = Path(sys.argv[4])
host_key = sys.argv[5]
recipe_sha = sys.argv[6]
observed_at, issued_at, expires_at = sys.argv[7], sys.argv[8], sys.argv[9]
now_dt = dt.datetime.fromisoformat(issued_at[:-1] + "+00:00") + dt.timedelta(seconds=30)

artifact = {
    "schema": handoff.clean_issue.ARTIFACT,
    "status": "prepared_artifacts_verified",
    "profile_sha256": "1" * 64,
    "image_sha256": "2" * 64,
    "inspection_sha256": "3" * 64,
    "recipe_sha256": recipe_sha,
    "incus_version": "6.0.4+deb13u1",
    "dnsmasq_base_version": "2.91-1+deb13u2",
    "deployment_authorized": False,
}
art_raw = (json.dumps(artifact, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
art_pin = hashlib.sha256(art_raw).hexdigest()
(bundle / "artifact-receipt.json").write_bytes(art_raw)
os.chmod(bundle / "artifact-receipt.json", 0o600)

obs = {
    "schema": handoff.OBSERVATION_SCHEMA,
    "artifact_receipt_sha256": art_pin,
    "image_sha256": "2" * 64,
    "instance_id": "inst-e2e-1",
    "target_id": "clean-e2e",
    "ssh_host_key": host_key,
    "machine_id_sha256": "4" * 64,
    "boot_id": "704c99fe-b941-4ab5-8255-8563e6eac2d6",
    "observation_channel": "provider_serial_console",
    "reviewer_role": "platform_launch_auditor",
    "first_boot_unique": True,
    "observed_at": observed_at,
    "issued_at": issued_at,
    "expires_at": expires_at,
}
obs_raw = (json.dumps(obs, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
obs_pin = hashlib.sha256(obs_raw).hexdigest()
(bundle / "launch-observation.json").write_bytes(obs_raw)
os.chmod(bundle / "launch-observation.json", 0o600)

rev = handoff.prepare_launch_review(str(bundle), artifact_receipt_pin=art_pin, launch_observation_pin=obs_pin, clock=lambda: now_dt)
(bundle / "launch-review.json").write_bytes(rev["launch_review"].encode("ascii"))
os.chmod(bundle / "launch-review.json", 0o600)

delivered = handoff.deliver_issuance(
    str(bundle), str(ctrl), str(host),
    artifact_receipt_pin=art_pin, launch_review_pin=rev["launch_review_sha256"],
    clock=lambda: now_dt,
)
print(json.dumps({"baseline_sha": delivered["controller_baseline_sha256"]}))
`
	cmd := exec.Command(python, "-B", "-c", pyDriver, handoffScript, bundleDir, ctrlDir, hostDir, hostKeyLine, incussetup.RecipeHash(), observedAt, issuedAt, expiresAt)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("handoff.py driver failed: %v\n%s", err, string(out))
	}
	var res struct {
		BaselineSHA string `json:"baseline_sha"`
	}
	if err := json.Unmarshal(out, &res); err != nil || res.BaselineSHA == "" {
		t.Fatalf("unexpected handoff output: %q (%v)", string(out), err)
	}

	source := incusSetupCleanBaselineSource{
		File:            filepath.Join(ctrlDir, "clean-baseline.json"),
		SHA256:          res.BaselineSHA,
		HostReceiptFile: filepath.Join(ctrlDir, "host-receipt.json"),
	}
	target := incussetup.Target{HostKey: hostKeyLine}
	loaded, err := source.loadFor(now, "clean-e2e", target)
	if err != nil {
		t.Fatalf("gateway loadFor rejected verbatim handoff.py delivery outputs: %v", err)
	}
	if loaded.BootID != "704c99fe-b941-4ab5-8255-8563e6eac2d6" || loaded.MachineIDSHA256 != strings.Repeat("4", 64) {
		t.Fatalf("unexpected loaded baseline: %+v", loaded)
	}

	// Verify enrollment guard refuses a dynamic connection whose daemon SPKI
	// differs from the verified setup anchor certificate.
	ctx := context.Background()
	store := managementStore(t)
	if err := store.InitializeIncusSetup(ctx); err != nil {
		t.Fatal(err)
	}

	writeSelfSigned := func(prefix string) (string, string, []byte, string) {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: prefix},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
		if err != nil {
			t.Fatal(err)
		}
		certParsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		spki := sha256.Sum256(certParsed.RawSubjectPublicKeyInfo)
		cp := filepath.Join(base, prefix+".crt")
		kp := filepath.Join(base, prefix+".key")
		pk, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0600); err != nil {
			t.Fatal(err)
		}
		return cp, kp, der, hex.EncodeToString(spki[:])
	}
	clientCert, clientKey, _, _ := writeSelfSigned("client")
	_, _, daemonDER, daemonSPKI := writeSelfSigned("daemon")
	_, _, _, wrongSPKI := writeSelfSigned("wrong-daemon")

	const listen = "10.22.0.5:8443"
	targetFull := incussetup.Target{
		Address: "10.22.0.5", Port: 22, User: "bootstrap",
		HostKey: hostKeyLine, AdminFingerprint: ssh.FingerprintSHA256(sshPub),
	}
	cfg := &adminConfiguration{
		EnableIncusSetup: true,
		IncusOnboarding: &onboardingConfiguration{
			Profiles: map[string]onboardingProfileConfiguration{
				"clean-profile": {
					TrustFromSetup: "clean-e2e",
					Endpoint:       "https://" + listen,
					Project:        "setup-clean",
					TLS:            securefiles.TLSFiles{Certificate: clientCert, Key: clientKey},
				},
			},
		},
		IncusSetup: &incusSetupConfiguration{
			Targets: map[string]incusSetupEntry{
				"clean-e2e": {
					Profile: "clean-profile",
					Target:  targetFull,
					Bootstrap: &incusSetupBootstrap{
						Project:               "setup-clean",
						Listen:                listen,
						ClientCertificateFile: clientCert,
					},
					CleanBaseline: &source,
				},
			},
		},
	}
	anchor, err := setupProfileAnchor(cfg, "clean-profile", cfg.IncusOnboarding.Profiles["clean-profile"], store)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("9", 64)
	if err := store.BeginIncusSetup(ctx, "clean-e2e", digest); err != nil {
		t.Fatal(err)
	}
	if err := store.FinishIncusSetupAnchor(ctx, "clean-e2e", digest, anchor.binding, daemonDER); err != nil {
		t.Fatal(err)
	}
	// Put approved dynamic connections with wrong and right daemon SPKIs.
	putApproved := func(id, spki string) {
		t.Helper()
		c, err := store.PutConnection(ctx, admission.Connection{
			ID: id, Endpoint: "https://" + listen, Project: "setup-clean",
			CredentialRef: "cred-1", ServerKeySHA256: spki,
		}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.TransitionConnection(ctx, id, c.Revision, "approved", spki); err != nil {
			t.Fatal(err)
		}
	}
	putApproved("dyn-wrong", wrongSPKI)
	putApproved("dyn-right", daemonSPKI)
	guard := buildCleanBaselineEnrollmentGuard(cfg, store)
	if err := guard(ctx, admission.DiscoveryReview{Profile: "dyn-wrong"}); err == nil {
		t.Fatal("guard allowed enrollment when dynamic connection daemon SPKI drifted from setup anchor")
	}
	if err := guard(ctx, admission.DiscoveryReview{Profile: "dyn-right"}); err != nil {
		t.Fatalf("guard refused matching dynamic connection daemon SPKI: %v", err)
	}
}
