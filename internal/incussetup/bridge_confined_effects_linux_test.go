//go:build linux && go1.26

package incussetup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDebian13DnsmasqBaseClosureWithConfinedPostinstManDBTriggerAndMissingDep(t *testing.T) {
	ctx := context.Background()
	pin := func(c string) string { return strings.Repeat(c, 64) }

	// Realistic Debian 13 base status: libc6 and man-db installed; libnetfilter-conntrack3 and dnsmasq-base absent.
	baseStatus := "" +
		"Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.41-12\n\n" +
		"Package: man-db\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.13.1-1\n\n"

	// Missing dependency: libnetfilter-conntrack3 (.tar.xz).
	depControl := map[string][]byte{
		"./control": []byte("Package: libnetfilter-conntrack3\nArchitecture: amd64\nVersion: 1.1.0-1\nDepends: libc6\nDescription: netfilter conntrack lib\n"),
	}
	depPayload := map[string][]byte{
		"./usr/lib/x86_64-linux-gnu/":                              nil,
		"./usr/lib/x86_64-linux-gnu/libnetfilter_conntrack.so.3.8": []byte("ELF-dep-fixture"),
	}
	depDeb := assembleArDeb(
		"control.tar.xz", buildCompressedTar(t, depControl, nil, "xz"),
		"data.tar.xz", buildCompressedTar(t, depPayload, nil, "xz"),
	)
	depSHA := hex.EncodeToString(sha256Array(depDeb))

	// Already-installed dependency archive passed in closure must be preserved untouched.
	libcDeb := assembleArDeb(
		"control.tar.xz", buildCompressedTar(t, map[string][]byte{
			"./control": []byte("Package: libc6\nArchitecture: amd64\nVersion: 2.41-12\nDescription: libc\n"),
		}, nil, "xz"),
		"data.tar.xz", buildCompressedTar(t, map[string][]byte{"./usr/lib/libc.marker": []byte("unused")}, nil, "xz"),
	)
	libcSHA := hex.EncodeToString(sha256Array(libcDeb))

	// Authentic Debian 13 dnsmasq-base (.tar.xz) with postinst and /usr/share/man manpage.
	postinstBytes := []byte("#!/bin/sh\nset -e\nif [ \"$1\" = \"configure\" ]; then\n  adduser --system --home /var/lib/misc --gecos dnsmasq --ingroup nogroup --disabled-password --quiet dnsmasq\nfi\n")
	postinstSHA := hex.EncodeToString(sha256Array(postinstBytes))
	rootControl := map[string][]byte{
		"./control":  []byte("Package: dnsmasq-base\nArchitecture: amd64\nVersion: 2.91-1+deb13u2\nDepends: libc6, libnetfilter-conntrack3\nDescription: DNS/DHCP daemon\n"),
		"./postinst": postinstBytes,
	}
	rootPayload := map[string][]byte{
		"./usr/sbin/":                       nil,
		"./usr/sbin/dnsmasq":                []byte("#!/bin/synthetic-dnsmasq-2.91\n"),
		"./usr/share/man/man8/":             nil,
		"./usr/share/man/man8/dnsmasq.8.gz": []byte("synthetic-manpage"),
	}
	rootDeb := assembleArDeb(
		"control.tar.xz", buildCompressedTar(t, rootControl, nil, "xz"),
		"data.tar.xz", buildCompressedTar(t, rootPayload, nil, "xz"),
	)
	rootSHA := hex.EncodeToString(sha256Array(rootDeb))

	setupRoot := func(t *testing.T, statusText string) (string, string, string, string) {
		t.Helper()
		root, statusSHA := setupFakeDPKGRoot(t, statusText)
		if err := os.MkdirAll(filepath.Join(root, "etc"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/group"), []byte("root:x:0:\nnogroup:x:65534:\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0:root:/root:/bin/bash\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/shadow"), []byte("root:*:19000:0:99999:7:::\n"), 0640); err != nil {
			t.Fatal(err)
		}
		// Register real Debian man-db file trigger interest on /usr/share/man.
		if err := os.WriteFile(filepath.Join(root, "var/lib/dpkg/triggers/File"), []byte("/usr/share/man man-db/noawait\n"), 0644); err != nil {
			t.Fatal(err)
		}
		// Install deterministic pinned /usr/bin/mandb tool inside fake rootfs.
		mandbMarker := filepath.Join(root, "var/cache/mandb-ran.txt")
		if err := os.MkdirAll(filepath.Join(root, "usr/bin"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "var/cache"), 0755); err != nil {
			t.Fatal(err)
		}
		mandbBody := []byte("#!/bin/sh\nprintf '%s' \"$*\" > " + mandbMarker + "\n")
		mandbPath := filepath.Join(root, "usr/bin/mandb")
		if err := os.WriteFile(mandbPath, mandbBody, 0755); err != nil {
			t.Fatal(err)
		}
		mandbSHA := hex.EncodeToString(sha256Array(mandbBody))
		return root, statusSHA, mandbSHA, mandbMarker
	}

	makeManifest := func(scriptSHA, mandbSHA string) *BridgeConfinedEffectManifest {
		m := &BridgeConfinedEffectManifest{
			Schema: BridgeConfinedEffectsSchema,
			Scripts: []BridgeConfinedScriptPolicy{
				{
					Package:      "dnsmasq-base",
					Version:      "2.91-1+deb13u2",
					ScriptName:   "postinst",
					ScriptSHA256: scriptSHA,
					Actions: []BridgeConfinedScriptAction{
						{Kind: "ensure_directory", Path: "/var/lib/misc", Mode: "0755"},
						{
							Kind: "ensure_system_account", Username: "dnsmasq", GroupName: "nogroup",
							HomeDir: "/var/lib/misc", Shell: "/usr/sbin/nologin",
							MinSystemUID: 100, MaxSystemUID: 999,
						},
					},
				},
			},
			Triggers: []BridgeConfinedTriggerPolicy{
				{
					Kind:         "file_interest",
					Trigger:      "/usr/share/man",
					OwnerPackage: "man-db",
					OwnerVersion: "2.13.1-1",
					ToolPath:     "/usr/bin/mandb",
					ToolSHA256:   mandbSHA,
					Args:         []string{"--quiet", "--no-purge"},
				},
			},
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := DecodeBridgeConfinedEffectManifest(raw, hex.EncodeToString(sha256Array(raw)))
		if err != nil {
			t.Fatalf("DecodeBridgeConfinedEffectManifest failed: %v", err)
		}
		return decoded
	}

	// 1. Positive end-to-end: missing dep + dnsmasq-base + real postinst + real man-db trigger.
	root, statusSHA, mandbSHA, mandbMarker := setupRoot(t, baseStatus)
	manifest := makeManifest(postinstSHA, mandbSHA)
	deps := []BoundedBridgePackageArchive{
		{Package: "libc6", Architecture: "amd64", Version: "2.41-12", ArchiveSHA256: libcSHA, ArchiveBytes: libcDeb},
		{Package: "libnetfilter-conntrack3", Architecture: "amd64", Version: "1.1.0-1", ArchiveSHA256: depSHA, ArchiveBytes: depDeb},
	}

	// Verify Add Server review inspector (InspectBridgeClosureEffects) accepts the closure with manifest.
	rootDebFile := filepath.Join(t.TempDir(), "dnsmasq-base.deb")
	if err := os.WriteFile(rootDebFile, rootDeb, 0600); err != nil {
		t.Fatal(err)
	}
	summary, reviewRefusal, err := InspectBridgeClosureEffects(rootDebFile, "dnsmasq-base", "amd64", "2.91-1+deb13u2", rootSHA, deps, manifest)
	if err != nil || reviewRefusal != nil || len(summary.ConfinedScripts) != 1 || len(summary.ConfinedTriggers) != 1 || len(summary.ClosurePackages) != 3 {
		t.Fatalf("InspectBridgeClosureEffects failed: summary=%+v refusal=%v err=%v", summary, reviewRefusal, err)
	}

	out, refusal, err := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
		RootFS: root, OwnerUID: uint32(os.Getuid()), TargetID: "deb13-edge",
		HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
		AttemptSHA256: pin("3"), PlanSHA256: pin("4"),
		BeforeStatusSHA: statusSHA, ArchiveSHA256: rootSHA, ArchiveBytes: rootDeb,
		DependencyArchives: deps, ConfinedManifest: manifest,
		Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1+deb13u2",
	})
	if err != nil || refusal != nil {
		t.Fatalf("Debian 13 confined closure apply failed: refusal=%v err=%v", refusal, err)
	}

	// Verify libc6 was marked already_satisfied (not overwritten), while libnetfilter-conntrack3 and dnsmasq-base installed.
	if len(out.EffectPlan.ClosureSteps) != 3 ||
		out.EffectPlan.ClosureSteps[0].Action != "already_satisfied" ||
		out.EffectPlan.ClosureSteps[1].Action != "install" ||
		out.EffectPlan.ClosureSteps[2].Action != "install" {
		t.Fatalf("unexpected closure steps: %+v", out.EffectPlan.ClosureSteps)
	}
	if _, err := os.Lstat(filepath.Join(root, "usr/lib/libc.marker")); !os.IsNotExist(err) {
		t.Fatal("already-installed dependency was unexpectedly overwritten")
	}
	// Verify dnsmasq system account & /var/lib/misc created natively without adduser/shell.
	passwdOut, err := os.ReadFile(filepath.Join(root, "etc/passwd"))
	if err != nil || !strings.Contains(string(passwdOut), "dnsmasq:x:999:65534:dnsmasq:/var/lib/misc:/usr/sbin/nologin\n") {
		t.Fatalf("expected confined dnsmasq system account in /etc/passwd, got:\n%s", passwdOut)
	}
	shadowOut, err := os.ReadFile(filepath.Join(root, "etc/shadow"))
	if err != nil || !strings.Contains(string(shadowOut), "dnsmasq:!:19000:") {
		t.Fatalf("expected locked dnsmasq shadow entry, got:\n%s", shadowOut)
	}
	if info, err := os.Stat(filepath.Join(root, "var/lib/misc")); err != nil || !info.IsDir() {
		t.Fatalf("expected /var/lib/misc dir created: %v", err)
	}
	// Verify pinned mandb trigger ran via open fd with exact fixed args.
	ranArgs, err := os.ReadFile(mandbMarker)
	if err != nil || string(ranArgs) != "--quiet --no-purge" {
		t.Fatalf("expected pinned mandb args '--quiet --no-purge', got %q err=%v", ranArgs, err)
	}
	// Verify updated status parses cleanly under target owner's strict classifier.
	afterStatus, err := os.ReadFile(filepath.Join(root, "var/lib/dpkg/status"))
	if err != nil {
		t.Fatal(err)
	}
	row, err := classifyCompleteBridgeDPKGStatus(afterStatus, "amd64")
	if err != nil || row.state != bridgeDPKGInstalled || row.version != "2.91-1+deb13u2" {
		t.Fatalf("strict status classifier rejected post-closure status: row=%+v err=%v", row, err)
	}
	if empty, _ := dirIsEmpty(filepath.Join(root, "var/lib/dpkg/updates")); !empty {
		t.Fatal("updates journal not cleaned after verified closure apply")
	}

	// 2. Tampered postinst (1 byte changed) must refuse pre-effect with RefusalMaintainerScripts and zero writes.
	t.Run("tampered_postinst_refused", func(t *testing.T) {
		r2, s2, mSHA2, _ := setupRoot(t, baseStatus)
		badManifest := makeManifest(pin("f"), mSHA2)
		_, ref, err := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
			RootFS: r2, OwnerUID: uint32(os.Getuid()), TargetID: "deb13-edge",
			HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
			AttemptSHA256: pin("3"), PlanSHA256: pin("4"),
			BeforeStatusSHA: s2, ArchiveSHA256: rootSHA, ArchiveBytes: rootDeb,
			DependencyArchives: deps, ConfinedManifest: badManifest,
			Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1+deb13u2",
		})
		if err != nil || ref == nil || ref.Code != RefusalMaintainerScripts {
			t.Fatalf("expected RefusalMaintainerScripts on postinst drift, got ref=%v err=%v", ref, err)
		}
		if _, statErr := os.Lstat(filepath.Join(r2, "usr/sbin/dnsmasq")); !os.IsNotExist(statErr) {
			t.Fatal("tampered postinst wrote payload")
		}
	})

	// 3. Installed man-db version drift must refuse pre-effect with RefusalTransitiveTriggers.
	t.Run("trigger_owner_version_drift_refused", func(t *testing.T) {
		driftedStatus := strings.Replace(baseStatus, "Version: 2.13.1-1", "Version: 2.13.1-2", 1)
		r3, s3, mSHA3, _ := setupRoot(t, driftedStatus)
		m3 := makeManifest(postinstSHA, mSHA3)
		_, ref, err := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
			RootFS: r3, OwnerUID: uint32(os.Getuid()), TargetID: "deb13-edge",
			HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
			AttemptSHA256: pin("3"), PlanSHA256: pin("4"),
			BeforeStatusSHA: s3, ArchiveSHA256: rootSHA, ArchiveBytes: rootDeb,
			DependencyArchives: deps, ConfinedManifest: m3,
			Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1+deb13u2",
		})
		if err != nil || ref == nil || ref.Code != RefusalTransitiveTriggers {
			t.Fatalf("expected RefusalTransitiveTriggers on man-db version drift, got ref=%v err=%v", ref, err)
		}
	})

	// 4. Interrupted after scripts_applied leaves durable journal hold and blocks blind replay.
	t.Run("interrupted_after_scripts_holds_for_review", func(t *testing.T) {
		r4, s4, mSHA4, _ := setupRoot(t, baseStatus)
		m4 := makeManifest(postinstSHA, mSHA4)
		_, _, err := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
			RootFS: r4, OwnerUID: uint32(os.Getuid()), TargetID: "deb13-edge",
			HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
			AttemptSHA256: pin("8"), PlanSHA256: pin("4"),
			BeforeStatusSHA: s4, ArchiveSHA256: rootSHA, ArchiveBytes: rootDeb,
			DependencyArchives: deps, ConfinedManifest: m4,
			Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1+deb13u2",
			FailAfterStage: "scripts_applied",
		})
		if err == nil {
			t.Fatal("expected simulated interruption after scripts_applied")
		}
		if empty, _ := dirIsEmpty(filepath.Join(r4, "var/lib/dpkg/updates")); empty {
			t.Fatal("interrupted apply did not retain durable journal marker")
		}
		_, replayRef, replayErr := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
			RootFS: r4, OwnerUID: uint32(os.Getuid()), TargetID: "deb13-edge",
			HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
			AttemptSHA256: pin("9"), PlanSHA256: pin("4"),
			BeforeStatusSHA: s4, ArchiveSHA256: rootSHA, ArchiveBytes: rootDeb,
			DependencyArchives: deps, ConfinedManifest: m4,
			Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1+deb13u2",
		})
		if replayErr != nil || replayRef == nil || replayRef.Code != RefusalPrestateDriftOrDirty {
			t.Fatalf("expected RefusalPrestateDriftOrDirty on replay after partial apply, got ref=%v err=%v", replayRef, replayErr)
		}
	})

	// 5. Missing dependency not supplied in DependencyArchives refuses pre-effect.
	t.Run("missing_dep_not_in_closure_refused", func(t *testing.T) {
		r5, s5, mSHA5, _ := setupRoot(t, baseStatus)
		m5 := makeManifest(postinstSHA, mSHA5)
		_, ref, err := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
			RootFS: r5, OwnerUID: uint32(os.Getuid()), TargetID: "deb13-edge",
			HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
			AttemptSHA256: pin("3"), PlanSHA256: pin("4"),
			BeforeStatusSHA: s5, ArchiveSHA256: rootSHA, ArchiveBytes: rootDeb,
			ConfinedManifest: m5,
			Package:          "dnsmasq-base", Architecture: "amd64", Version: "2.91-1+deb13u2",
		})
		if err != nil || ref == nil || ref.Code != RefusalUnsatisfiedDepends || !bytes.Contains([]byte(strings.Join(ref.Detail, ",")), []byte("libnetfilter-conntrack3")) {
			t.Fatalf("expected RefusalUnsatisfiedDepends naming libnetfilter-conntrack3, got ref=%v err=%v", ref, err)
		}
	})

	// 6. Sealed memfd closure bundle round-trips through target-owner -> worker handoff and rejects digest mismatch.
	t.Run("sealed_worker_closure_bundle_handoff", func(t *testing.T) {
		sealed, digest, err := sealBridgeWorkerClosureBundle(manifest, deps)
		if err != nil {
			t.Fatalf("sealBridgeWorkerClosureBundle: %v", err)
		}
		defer sealed.Close()
		gotManifest, gotDeps, err := readSealedBridgeWorkerClosureBundle(sealed, digest)
		if err != nil {
			t.Fatalf("readSealedBridgeWorkerClosureBundle: %v", err)
		}
		if gotManifest == nil || len(gotManifest.Scripts) != 1 || len(gotManifest.Triggers) != 1 || len(gotDeps) != 2 || gotDeps[1].Package != "libnetfilter-conntrack3" {
			t.Fatalf("unexpected decoded closure bundle: manifest=%+v deps=%+v", gotManifest, gotDeps)
		}
		if _, _, err := readSealedBridgeWorkerClosureBundle(sealed, pin("f")); err == nil {
			t.Fatal("expected sealed closure bundle digest mismatch to fail closed")
		}
	})
}

func sha256Array(raw []byte) []byte {
	sum := sha256.Sum256(raw)
	return sum[:]
}
