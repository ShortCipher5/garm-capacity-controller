//go:build linux

package incussetup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

func TestTier2InstalledMonitorProbeDistinguishesAbsenceWiredUnwiredAndMismatch(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	base := t.TempDir()
	if err := os.Chmod(base, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "etc"), 0755); err != nil {
		t.Fatal(err)
	}
	machineBytes := []byte("0123456789abcdef0123456789abcdef\n")
	if err := os.WriteFile(filepath.Join(base, "etc/machine-id"), machineBytes, 0644); err != nil {
		t.Fatal(err)
	}
	machineHash := sha256.Sum256(machineBytes)
	machineHex := hex.EncodeToString(machineHash[:])

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	_, adminPriv, _ := ed25519.GenerateKey(rand.Reader)
	adminSigner, _ := ssh.NewSignerFromKey(adminPriv)
	_, monPriv, _ := ed25519.GenerateKey(rand.Reader)
	monSigner, _ := ssh.NewSignerFromKey(monPriv)

	target := Target{
		Address:          "10.30.0.10",
		Port:             22,
		User:             "bootstrap",
		HostKey:          strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))),
		AdminFingerprint: ssh.FingerprintSHA256(adminSigner.PublicKey()),
	}
	restrictedFP := ssh.FingerprintSHA256(monSigner.PublicKey())
	hostSHA, ok := target.Tier2MonitorProbeHostSHA256("edge-mon-1", restrictedFP)
	if !ok {
		t.Fatal("failed to derive monitor probe host SHA-256")
	}
	// Reusing admin SSH key for monitor probe must refuse.
	if _, ok := target.Tier2MonitorProbeHostSHA256("edge-mon-1", target.AdminFingerprint); ok {
		t.Fatal("monitor probe accepted setup/admin SSH key")
	}

	collectorBytes := []byte("compatible-pressure-collector-v1")
	collectorHash := sha256.Sum256(collectorBytes)
	collectorHex := hex.EncodeToString(collectorHash[:])
	bootID := "704c99fe-b941-4ab5-8255-8563e6eac2d6"
	execPin := strings.Repeat("a", 64)

	deployed := tier2MonitorInstalledReceiptBody{
		Protocol:             tier2MonitorProbeProtocol,
		Profile:              tier2MonitorInstalledProfile,
		Enabled:              true,
		TargetID:             "edge-mon-1",
		TargetHostSHA256:     hostSHA,
		MachineIDSHA256:      machineHex,
		BootID:               bootID,
		ExecutableSHA256:     execPin,
		CollectorSHA256:      collectorHex,
		RestrictedWiringPath: "/etc/garm/pressure-authorized-keys",
		RestrictedCommand:    "/usr/local/libexec/capacity-host-inventory",
		ExpiresUnixMS:        now.Add(time.Hour).UnixMilli(),
	}
	receiptRaw, err := json.Marshal(deployed)
	if err != nil {
		t.Fatal(err)
	}
	receiptSum := sha256.Sum256(receiptRaw)
	policy := Tier2MonitorProbePolicy{ReceiptSHA256: hex.EncodeToString(receiptSum[:])}

	rootFD, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(rootFD) })

	runProbe := func(observedBoot string) (Tier2MonitorInventory, error) {
		ch := tier2MonitorProbeChallenge{
			Protocol:        tier2MonitorProbeProtocol,
			TargetID:        deployed.TargetID,
			HostSHA256:      hostSHA,
			Nonce:           strings.Repeat("b", 64),
			Collector:       Tier2PressureCollector,
			NotBeforeUnixMS: now.Add(-time.Second).UnixMilli(),
			ExpiresUnixMS:   now.Add(5 * time.Second).UnixMilli(),
		}
		reqRaw, err := json.Marshal(tier2MonitorProbeRequest{Protocol: tier2MonitorProbeProtocol, Challenge: ch, Policy: policy})
		if err != nil {
			t.Fatal(err)
		}
		replyRaw, err := serveTier2InstalledMonitorProbe(ctx, reqRaw, receiptRaw,
			func() time.Time { return now },
			func() (string, error) { return observedBoot, nil },
			func(_ context.Context, pin string) bool { return pin == execPin },
			func(scope context.Context, d tier2MonitorInstalledReceiptBody) (tier2MonitorObservedHost, error) {
				return observeTier2LocalMonitorHost(scope, rootFD, uint32(os.Getuid()), d)
			})
		if err != nil {
			return Tier2MonitorInventory{}, err
		}
		parsed, ok := decodeTier2MonitorProbeReply(replyRaw, reqRaw, ch, now)
		if !ok {
			t.Fatal("failed to decode valid reply")
		}
		return Tier2MonitorInventory{
			HostID:          "host-mon-1",
			MachineIDSHA256: parsed.MachineIDSHA256,
			BootID:          parsed.BootID,
			Collector:       parsed.Collector,
			ArtifactSHA256:  parsed.ArtifactSHA256,
			Activation:      Tier2MonitorFixedSSH,
			ObservedAt:      now,
			Complete:        parsed.Complete,
			Installed:       parsed.Installed,
			ActivationKnown: parsed.ActivationKnown,
			Active:          parsed.Active,
		}, nil
	}

	monTarget := Tier2MonitorTarget{
		HostID:          "host-mon-1",
		MachineIDSHA256: machineHex,
		BootID:          bootID,
		Collector:       Tier2PressureCollector,
		ArtifactSHA256:  collectorHex,
		Activation:      Tier2MonitorFixedSSH,
	}

	// 1. Confirmed absence when fixed slot and all alternate slots return ENOENT.
	inv, err := runProbe(bootID)
	if err != nil || inv.Installed || !inv.Complete {
		t.Fatalf("expected confirmed absence, got %+v, %v", inv, err)
	}
	if rev := inspectTier2Monitor(ctx, monTarget, Tier2MonitorSources{
		Inventory: func(context.Context, Tier2MonitorTarget) (Tier2MonitorInventory, error) { return inv, nil },
	}, func() time.Time { return now }); rev.State != Tier2MonitorAbsent {
		t.Fatalf("expected absent state, got %+v", rev)
	}

	// 2. Foreign alternate collector slot prevents claiming confirmed absence.
	altPath := filepath.Join(base, "usr/local/bin/capacity-host-inventory")
	if err := os.MkdirAll(filepath.Dir(altPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(altPath, []byte("foreign"), 0755); err != nil {
		t.Fatal(err)
	}
	inv, err = runProbe(bootID)
	if err != nil || inv.Installed || inv.Complete {
		t.Fatalf("foreign alternate slot must keep absence incomplete, got %+v, %v", inv, err)
	}
	if rev := inspectTier2Monitor(ctx, monTarget, Tier2MonitorSources{
		Inventory: func(context.Context, Tier2MonitorTarget) (Tier2MonitorInventory, error) { return inv, nil },
	}, func() time.Time { return now }); rev.State != Tier2MonitorUnknown {
		t.Fatalf("expected unknown on foreign alternate slot, got %+v", rev)
	}
	_ = os.Remove(altPath)

	// 3. Installed compatible binary, no wiring -> installed_inactive.
	collectorPath := filepath.Join(base, localTier2CollectorPath)
	if err := os.MkdirAll(filepath.Dir(collectorPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(collectorPath, collectorBytes, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(collectorPath, 0755); err != nil {
		t.Fatal(err)
	}
	inv, err = runProbe(bootID)
	if err != nil || !inv.Installed || !inv.ActivationKnown || inv.Active {
		t.Fatalf("expected installed inactive, got %+v, %v", inv, err)
	}
	if rev := inspectTier2Monitor(ctx, monTarget, Tier2MonitorSources{
		Inventory: func(context.Context, Tier2MonitorTarget) (Tier2MonitorInventory, error) { return inv, nil },
	}, func() time.Time { return now }); rev.State != Tier2MonitorInactive {
		t.Fatalf("expected installed_inactive, got %+v", rev)
	}

	// 4. Installed compatible binary + strict forced-command wiring -> active, installed_not_enrolled when roster absent.
	wiringPath := filepath.Join(base, "etc/garm/pressure-authorized-keys")
	if err := os.MkdirAll(filepath.Dir(wiringPath), 0755); err != nil {
		t.Fatal(err)
	}
	validWiring := `command="/usr/local/libexec/capacity-host-inventory",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData` + "\n"
	if err := os.WriteFile(wiringPath, []byte(validWiring), 0644); err != nil {
		t.Fatal(err)
	}
	inv, err = runProbe(bootID)
	if err != nil || !inv.Installed || !inv.ActivationKnown || !inv.Active {
		t.Fatalf("expected installed active, got %+v, %v", inv, err)
	}
	if rev := inspectTier2Monitor(ctx, monTarget, Tier2MonitorSources{
		Inventory: func(context.Context, Tier2MonitorTarget) (Tier2MonitorInventory, error) { return inv, nil },
		Roster: func(context.Context, Tier2MonitorTarget) (Tier2MonitorRoster, error) {
			return Tier2MonitorRoster{CheckedAt: now, Absent: true}, nil
		},
	}, func() time.Time { return now }); rev.State != Tier2MonitorNotEnrolled {
		t.Fatalf("expected installed_not_enrolled, got %+v", rev)
	}

	// 5. Unrestricted SSH authorized_keys entry must fail closed (activation unknown).
	if err := os.WriteFile(wiringPath, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData\n"), 0644); err != nil {
		t.Fatal(err)
	}
	inv, err = runProbe(bootID)
	if err != nil || inv.ActivationKnown || inv.Active {
		t.Fatalf("unrestricted SSH key must not count as active wiring, got %+v, %v", inv, err)
	}

	// 6. Boot ID drift (replaced/rebooted host) surfaces ownership_mismatch.
	inv, err = runProbe("99999999-2222-4333-8444-555555555555")
	if err != nil {
		t.Fatalf("probe failed unexpectedly: %v", err)
	}
	if rev := inspectTier2Monitor(ctx, monTarget, Tier2MonitorSources{
		Inventory: func(context.Context, Tier2MonitorTarget) (Tier2MonitorInventory, error) { return inv, nil },
	}, func() time.Time { return now }); rev.State != Tier2MonitorMismatch {
		t.Fatalf("changed boot ID must surface ownership_mismatch, got %+v", rev)
	}
}
