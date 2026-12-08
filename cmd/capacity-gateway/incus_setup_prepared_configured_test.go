package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"golang.org/x/crypto/ssh"
)

func TestPreparedConfiguredDiagnosticConfigurationDefault(t *testing.T) {
	var entry incusSetupEntry
	if err := json.Unmarshal([]byte(`{}`), &entry); err != nil || entry.PreparedConfiguredDiagnostics {
		t.Fatal("existing target enabled the optional diagnostic")
	}
	if err := json.Unmarshal([]byte(`{"prepared_configured_diagnostics":true}`), &entry); err != nil || !entry.PreparedConfiguredDiagnostics {
		t.Fatal("new explicit opt-in did not parse")
	}
}

func TestPreparedConfiguredObserverUsesExistingProtectedScope(t *testing.T) {
	for _, scenario := range []string{"confirmed", "no DER anchor", "stale report", "wrong version", "route identity changed", "file withdrawn", "journal advanced", "held before observation"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			const id = "clean-target"
			store := managementStore(t)
			if err := store.InitializeIncusSetup(ctx); err != nil {
				t.Fatal(err)
			}
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := ssh.NewSignerFromKey(private)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			leaf := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic prepared Incus"},
				NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
			der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, private)
			if err != nil {
				t.Fatal(err)
			}
			const listen = "10.17.0.3:8443"
			target := incussetup.Target{Address: "10.17.0.3", Port: 22, User: "bootstrap", HostKey: string(ssh.MarshalAuthorizedKey(signer.PublicKey())),
				AdminFingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
				Bootstrap:        &incussetup.ConnectorBootstrap{Project: "setup-stock", Listen: listen, Fingerprint: fmtPreparedLeafDigest(der), PublicDER: base64.StdEncoding.EncodeToString(der)}}
			pin := func(s string) string { return strings.Repeat(s, 64) }
			b := incussetup.CleanBaseline{ProfileSHA256: pin("1"), ImageSHA256: pin("2"), InspectionSHA256: pin("3"), RecipeSHA256: incussetup.RecipeHash(),
				MachineIDSHA256: pin("4"), BootID: "704c99fe-b941-4ab5-8255-8563e6eac2d6",
				IncusPackageVersion: "6.0.4-2+deb13u1", DNSMasqPackageVersion: "2.91-1",
				IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
			receipt := map[string]string{
				"schema": "garm-tier2-clean-instance-issuance/v1", "target_id": id, "ssh_host_key": strings.TrimSpace(target.HostKey),
				"instance_id": "instance-1", "artifact_receipt_sha256": pin("5"), "launch_review_sha256": pin("6"),
				"profile_sha256": b.ProfileSHA256, "image_sha256": b.ImageSHA256, "inspection_sha256": b.InspectionSHA256,
				"recipe_sha256": b.RecipeSHA256, "machine_id_sha256": b.MachineIDSHA256, "boot_id": b.BootID,
				"incus_version": b.IncusPackageVersion, "dnsmasq_base_version": b.DNSMasqPackageVersion,
				"issued_at": b.IssuedAt.Format(time.RFC3339), "expires_at": b.ExpiresAt.Format(time.RFC3339),
			}
			marshal := func(v any) []byte {
				raw, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			dir := t.TempDir()
			raw := append(marshal(receipt), '\n')
			b.HostProvisionSHA256 = fmtPreparedLeafDigest(raw)
			baseline := marshal(b)
			clean := incusSetupCleanBaselineSource{File: filepath.Join(dir, "controller"), HostReceiptFile: filepath.Join(dir, "receipt"), SHA256: fmtPreparedLeafDigest(baseline)}
			if err := os.WriteFile(clean.File, baseline, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(clean.HostReceiptFile, raw, 0600); err != nil {
				t.Fatal(err)
			}

			anchor := &setupAnchorSource{id: id, binding: pin("7"), store: store,
				profile: onboardingProfileConfiguration{TrustFromSetup: id, Endpoint: "https://" + listen, Project: "setup-stock"}}
			attempt := admission.IncusSetupAttempt{Target: id, Digest: pin("8"), Status: "verified"}
			if err := store.BeginIncusSetup(ctx, id, attempt.Digest); err != nil {
				t.Fatal(err)
			}
			if scenario == "no DER anchor" {
				if err := store.FinishIncusSetup(ctx, id, attempt.Digest, "verified"); err != nil {
					t.Fatal(err)
				}
			} else if err := store.FinishIncusSetupAnchor(ctx, id, attempt.Digest, anchor.binding, der); err != nil {
				t.Fatal(err)
			}

			observer := newPreparedConfiguredObserver(id, target, &clean, anchor, func(context.Context) (ssh.Signer, error) {
				t.Fatal("fixture must not use the real network")
				return nil, nil
			})
			if observer == nil {
				t.Fatal("valid prepared diagnostic scope suppressed")
			}
			leafHash := fmtPreparedLeafDigest(der)
			physCalls, witnessCalls := 0, 0
			observer.physical = func(_ context.Context, currentDER []byte) (preparedConfiguredPhysical, error) {
				physCalls++
				if fmtPreparedLeafDigest(currentDER) != leafHash {
					t.Fatal("physical probe did not receive the retained DER")
				}
				p := preparedConfiguredPhysical{leaf: leafHash, version: "6.0.4", key: pin("a"), origin: pin("b"), scope: pin("c"), server: "synthetic"}
				if scenario == "wrong version" {
					p.version = "6.0.5"
				}
				if scenario == "route identity changed" && physCalls == 2 {
					p.server = "other"
				}
				return p, nil
			}
			observer.witness = func(scope context.Context, actual incussetup.CleanBaseline, observed incussetup.PreparedConfiguredPin,
				guard func(context.Context) bool) (incussetup.PreparedConfiguredFacts, error) {
				witnessCalls++
				if actual != b || observed != (incussetup.PreparedConfiguredPin{Listen: listen, LeafSHA256: leafHash, ServerVersion: "6.0.4"}) ||
					!guard(scope) {
					t.Fatal("witness received invalid protected scope")
				}
				switch scenario {
				case "file withdrawn":
					if err := os.Remove(clean.HostReceiptFile); err != nil {
						t.Fatal(err)
					}
				case "journal advanced":
					if err := store.BeginIncusSetup(scope, id, pin("9")); err != nil {
						t.Fatal(err)
					}
				}
				if (scenario == "file withdrawn" || scenario == "journal advanced") && guard(scope) {
					t.Fatal("witness guard allowed withdrawn or held scope")
				}
				return incussetup.PreparedConfiguredFacts{ServerVersion: "6.0.4", LeafSHA256: leafHash, RootPool: "scoped-dir"}, nil
			}
			disabled := false
			report := incussetup.Report{State: "configured", Outcome: "observed", RootStorageDriver: "dir", Certificate: leafHash, Version: "6.0.4", Eligible: &disabled}
			if scenario == "stale report" {
				report.Certificate = pin("e")
			}
			if scenario == "held before observation" {
				if err := store.BeginIncusSetup(ctx, id, pin("9")); err != nil {
					t.Fatal(err)
				}
			}
			got, ok := observer.observe(ctx, report, attempt)
			if ok != (scenario == "confirmed") || ok && (got.RootPool != "scoped-dir" || got.IncusPackageVersion != b.IncusPackageVersion ||
				got.DNSMasqBaseVersion != b.DNSMasqPackageVersion) {
				t.Fatalf("unexpected facts: %+v %t", got, ok)
			}
			switch scenario {
			case "confirmed", "route identity changed":
				if physCalls != 2 || witnessCalls != 1 {
					t.Fatalf("missing route bracket: %d,%d", physCalls, witnessCalls)
				}
			case "file withdrawn", "journal advanced":
				if physCalls != 1 || witnessCalls != 1 {
					t.Fatalf("failed post-check contacted route: %d,%d", physCalls, witnessCalls)
				}
			case "wrong version":
				if physCalls != 1 || witnessCalls != 0 {
					t.Fatalf("version mismatch reached witness: %d,%d", physCalls, witnessCalls)
				}
			default:
				if physCalls != 0 || witnessCalls != 0 {
					t.Fatalf("unapproved journal or pin reached network functions: %d,%d", physCalls, witnessCalls)
				}
			}
		})
	}
}
