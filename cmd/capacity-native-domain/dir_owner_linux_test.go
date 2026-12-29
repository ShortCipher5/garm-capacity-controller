//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedomain"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func sampleDirOwnerConfig() dirOwnerConfiguration {
	h := func(c string) string { return strings.Repeat(c, 64) }
	files := map[string]string{"bin/Runner.Listener": h("6"), "bin/Runner.Listener.dll": h("7")}
	filesRaw, _ := json.Marshal(files)
	policySpec := nativeapi.PolicySpec{
		Version:        nativeapi.GuardedDirPolicyVersion,
		Controller:     "controller",
		Host:           "host-a",
		DomainID:       h("f"),
		NativeSHA256:   h("1"),
		LauncherSHA256: h("2"),
		ServerVersion:  nativeapi.GuardedDirNativeVersion,
		EgressDigest:   h("3"),
		Pools: map[string]nativeapi.Pool{
			"33333333-3333-4333-8333-333333333333": {
				StoragePool:      "isolated",
				Bridge:           "garmbr0",
				Flavor:           "small",
				Image:            "ubuntu-24.04",
				Fingerprint:      h("4"),
				Type:             "container",
				Arch:             "amd64",
				ExpectedProfiles: []string{"default"},
				ProtectedImage: &protectedboot.ImageDescriptor{
					InitSHA256:     h("5"),
					LauncherSHA256: h("5"),
					BundleDigest:   protectedboot.Hash(filesRaw),
					RunnerRelease:  protectedboot.PinnedRunnerRelease,
					UID:            1001,
					GID:            1001,
					Files:          files,
				},
			},
		},
	}
	pol, err := nativeapi.NewGuardedDirPolicy(policySpec)
	if err != nil {
		panic(err)
	}
	a := nativeidentity.DirAllocation{
		Version:             nativeidentity.DirStagedAllocationVersion,
		StorageBackend:      nativeidentity.DirStorageBackend,
		ID:                  h("a"),
		RequestKey:          h("a"),
		Controller:          "controller",
		RepositoryID:        "11111111-1111-4111-8111-111111111111",
		GroupID:             "22222222-2222-4222-8222-222222222222",
		Host:                "host-a",
		GARMPoolID:          "33333333-3333-4333-8333-333333333333",
		NativeProject:       "default",
		NativePool:          "isolated",
		NativeServerKey:     h("c"),
		NativeOrigin:        h("d"),
		NativeScope:         h("e"),
		DomainID:            h("f"),
		PolicyDigest:        pol.Digest(),
		OwnerIncarnation:    h("7"),
		OwnerScopeSHA256:    h("8"),
		BootID:              "44444444-4444-4444-8444-444444444444",
		KernelRelease:       "6.12.1-fixture",
		MountNamespaceInode: 1,
		BackingDirectory:    nativeidentity.DirMount{MountID: 19, Inode: 80, DeviceMajor: 253},
		BackingFile:         nativeidentity.DirMount{MountID: 19, Inode: 82, DeviceMajor: 253},
		SourceDirectory:     nativeidentity.DirMount{MountID: 20, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		FilesystemUUID:      "55555555-5555-4555-8555-555555555555",
		LoopIndex:           9,
		DiskSequence:        33,
		AllocatedBytes:      1 << 30,
	}
	return dirOwnerConfiguration{
		EnableDirOwner:       false,
		DomainDir:            "/var/lib/garm-dir-owner/domain-a",
		Daemon:               "/usr/libexec/incus/incusd",
		Launcher:             "/usr/libexec/garm-capacity/capacity-native-launch",
		RunnerImage:          "/var/lib/garm-dir-owner/images/runner.tar.gz",
		ImageByteLimit:       1 << 30,
		LXCVersion:           "6.0.2",
		NativeServerName:     "host-a",
		Policy:               policySpec,
		Allocation:           a,
		Paths:                remotedisktelemetry.GuardedDirPaths{BackingDirectory: "/var/lib/garm-dir-custody/backing", BackingFile: "/var/lib/garm-dir-custody/backing/alloc.img", SourceDirectory: "/var/lib/garm-dir-custody/mounts/alloc"},
		Listen:               "127.0.0.1:9443",
		WriterLeaf:           h("1"),
		OwnerClientLeaf:      h("2"),
		WriterPublicKeyHex:   h("3"),
		StoragePublicKeyHex:  h("4"),
		OwnerReceiptSeedFile: "/etc/garm-dir-owner/receipt.seed",
		KeeperOwnerSPKI:      h("5"),
		InitialKeeperHead:    writeranchor.Head{Epoch: 1, CheckpointSHA256: h("6")},
		CustodianEndpoint:    "https://127.0.0.1:9444",
		CustodianServerSPKI:  h("7"),
		FenceEndpoint:        "https://127.0.0.1:9445",
		FenceServerSPKI:      h("8"),
		ExclusionEndpoint:    "https://127.0.0.1:9446",
		ExclusionServerSPKI:  h("9"),
		ExclusionPolicySHA:   h("a"),
	}
}

func TestDirOwnerDefaultOffAndUnitRender(t *testing.T) {
	var out bytes.Buffer
	err := run([]string{"--dir-owner-config=/etc/garm/dir-owner.json"}, &out)
	if !errors.Is(err, errDirOwnerDisabled) {
		t.Fatalf("expected errDirOwnerDisabled without opt-in flag, got %v", err)
	}
	cfg := sampleDirOwnerConfig()
	if err := validateDirOwnerConfig(cfg); err != nil {
		t.Fatalf("sample dir owner config failed validation: %v", err)
	}
	unit, err := dirOwnerUnit(cfg, "/etc/garm-dir-owner/owner.json")
	if err != nil {
		t.Fatalf("dirOwnerUnit failed: %v", err)
	}
	for _, want := range []string{
		"--allow-experimental-dir-owner",
		"PrivateDevices=yes",
		"DevicePolicy=strict",
		"DeviceAllow=/dev/null rw",
		"InaccessiblePaths=/var/lib/garm-dir-custody/backing",
		"Restart=no",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("rendered unit missing %q:\n%s", want, unit)
		}
	}
	if strings.Count(unit, "\nDeviceAllow=") != 1 {
		t.Fatalf("rendered unit must allow only the null device:\n%s", unit)
	}
	if strings.Contains(unit, "CAP_DAC_READ_SEARCH") || strings.Contains(unit, "CAP_SYS_RAWIO") || strings.Contains(unit, "[Install]") {
		t.Fatalf("rendered unit contains forbidden capability or auto-install section:\n%s", unit)
	}
}

// Strict device policy otherwise denies systemd's own default stdin=null
// before the service executable can run (status 208/STDIN).
func TestGuardedDirStrictUnitNullDeviceOnly(t *testing.T) {
	for _, name := range []string{
		"garm-dir-fence.service.template",
		"garm-dir-intake-broker.service.template",
		"garm-dir-owner.service.template",
		"garm-tier1-writer-dir.service.template",
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile("../../deploy/guarded-dir/systemd/" + name)
			if err != nil {
				t.Fatal(err)
			}
			unit := "\n" + string(raw)
			if !strings.Contains(unit, "\nPrivateDevices=yes\n") ||
				!strings.Contains(unit, "\nDevicePolicy=strict\n") ||
				!strings.Contains(unit, "\nDeviceAllow=/dev/null rw\n") ||
				strings.Count(unit, "\nDeviceAllow=") != 1 {
				t.Fatal("strict guarded-dir unit must allow only /dev/null")
			}
		})
	}
}

func TestDirOwnerPreflightReportsExplicitHolds(t *testing.T) {
	cfg := sampleDirOwnerConfig()
	report := inspectDirOwnerPreflight(t.Context(), cfg)
	if report.Status != "observation_only" {
		t.Fatalf("expected observation_only, got %q", report.Status)
	}
	if report.IntakeAuthorityStatus != "held_upstream_stock_github_garm_contract_missing" {
		t.Fatalf("unexpected intake authority status: %q", report.IntakeAuthorityStatus)
	}
	raw, _ := json.Marshal(report)
	text := string(raw)
	for _, want := range []string{"dir_owner_disabled_in_config", "independent_storage_exclusion", "enforced_runner_intake_closure"} {
		if !strings.Contains(text, want) {
			t.Fatalf("preflight report missing hold %q: %s", want, text)
		}
	}
	if strings.Contains(text, "unapproved_runner_release") {
		t.Fatalf("approved runner release %s unexpectedly held: %s", protectedboot.PinnedRunnerRelease, text)
	}
	// Deprecated/unknown runner release MUST hold explicitly!
	oldCfg := sampleDirOwnerConfig()
	pool := oldCfg.Policy.Pools[oldCfg.Allocation.GARMPoolID]
	pool.ProtectedImage.RunnerRelease = "2.321.0"
	oldCfg.Policy.Pools[oldCfg.Allocation.GARMPoolID] = pool
	oldReport := inspectDirOwnerPreflight(t.Context(), oldCfg)
	if !strings.Contains(strings.Join(oldReport.HoldReasons, ","), "unapproved_runner_release") {
		t.Fatalf("deprecated runner release 2.321.0 was not held: %v", oldReport.HoldReasons)
	}
}

func TestDirOwnerHoldsBundledEgressEvenWithConfiguredAuthority(t *testing.T) {
	cfg := sampleDirOwnerConfig()
	cfg.EnableDirOwner = true
	cfg.IntakeAuthority = &dirOwnerIntakeConfig{
		Continuity: dirintake.ContinuityPin{
			PublicKeyHex: "5866666666666666666666666666666666666666666666666666666666666666",
			LeaseID:      strings.Repeat("b", 64), EnforcementSHA256: strings.Repeat("c", 64),
		},
	}
	if !cfg.IntakeAuthority.Continuity.Valid() {
		t.Fatal("invalid continuity pin fixture")
	}
	report := inspectDirOwnerPreflight(t.Context(), cfg)
	if report.Status != "observation_only" || report.IntakeAuthorityStatus != "configured_external_authority" ||
		report.Egress.ExclusivePathReady || report.Egress.HoldReason != nativedomain.DirEgressAttachmentHold {
		t.Fatalf("configuration was confused with an egress attachment: %+v", report)
	}
	if err := startConfiguredDirOwner(t.Context(), cfg); !errors.Is(err, errDirOwnerEgress) {
		t.Fatalf("installed startup did not hold before setup: %v", err)
	}
}

func TestGenerationOwnerStartsWithUnconsumedNativeJournal(t *testing.T) {
	parent := t.TempDir()
	path := nativeCapsuleJournal(parent)
	if path == parent {
		t.Fatal("owner journal already exists at generation selection")
	}
	a := sampleDirOwnerConfig().Allocation
	_, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key := signer.Public().(ed25519.PublicKey)
	if _, err := nativeapi.ReadRetainedCapsuleExit(path, a, key); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh fenced generation refused before birth: %v", err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := nativeapi.ReadRetainedCapsuleExit(path, a, key); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owner reopened consumed journal without a positive exit: %v", err)
	}
}
