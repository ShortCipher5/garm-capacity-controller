//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"golang.org/x/crypto/ssh"
)

func tier2ZFSLocalReceiptFixture(t *testing.T) (incusSetupEntry, incussetup.Target, tier2LocalZFSReceipt, func(tier2LocalZFSReceipt) incusSetupEntry) {
	t.Helper()
	_, existing, _, _ := tier2BridgeConfigFixture(t)
	name := filepath.Join(filepath.Dir(existing), "zfs-probe-receipt.json")
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshKey, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	tgt := incussetup.Target{
		Address: "192.0.2.20", Port: 22, User: "setup",
		HostKey: string(ssh.MarshalAuthorizedKey(sshKey.PublicKey())), AdminFingerprint: ssh.FingerprintSHA256(sshKey.PublicKey()),
	}
	host, ok := tgt.Tier2StorageProbeHostSHA256("server1")
	if !ok {
		t.Fatal("fixture host scope not derivable")
	}
	receipt := tier2LocalZFSReceipt{
		Protocol: "garm-tier2-storage-inspect/v2", Profile: "garm-tier2-storage-passive-linux/v1",
		Enabled: true, TargetID: "server1", TargetHostSHA256: host, MachineIDSHA256: strings.Repeat("2", 64),
		ExecutableSHA256: strings.Repeat("3", 64), ExpiresUnixMS: time.Now().Add(time.Hour).UnixMilli(),
	}
	write := func(r tier2LocalZFSReceipt) incusSetupEntry {
		t.Helper()
		raw, err := json.Marshal(r)
		if err != nil || os.WriteFile(name, raw, 0600) != nil {
			t.Fatal("write synthetic receipt", err)
		}
		sum := sha256.Sum256(raw)
		return incusSetupEntry{StoragePreflightDriver: "zfs", ZFSProbeReceiptFile: name, ZFSProbeReceiptSHA256: hex.EncodeToString(sum[:])}
	}
	return write(receipt), tgt, receipt, write
}

func TestTier2ZFSProbeReceiptRequiresExactPrivateTarget(t *testing.T) {
	entry, target, receipt, write := tier2ZFSLocalReceiptFixture(t)
	source, err := newTier2ZFSReceiptSource(entry, "server1", target)
	if err != nil || source == nil {
		t.Fatalf("protected transport policy rejected: %v", err)
	}
	if _, ok := source.current(time.Now()); !ok {
		t.Fatal("exact local mirror rejected")
	}
	for _, mutate := range []func(*incusSetupEntry){
		func(e *incusSetupEntry) { e.StoragePreflightDriver = "dir" },
		func(e *incusSetupEntry) { e.ZFSProbeReceiptSHA256 = strings.Repeat("0", 64) },
		func(e *incusSetupEntry) { e.ZFSProbeReceiptFile = "relative" },
	} {
		bad := entry
		mutate(&bad)
		if s, err := newTier2ZFSReceiptSource(bad, "server1", target); err == nil || s != nil {
			t.Fatalf("accepted unscoped or conflicting startup input: %+v", bad)
		}
	}
	if s, err := newTier2ZFSReceiptSource(incusSetupEntry{StoragePreflightDriver: "zfs"}, "server1", target); err != nil || s != nil {
		t.Fatalf("default unexpectedly enabled: %v", err)
	}
	for _, mutate := range []func(*tier2LocalZFSReceipt){
		func(r *tier2LocalZFSReceipt) { r.Enabled = false },
		func(r *tier2LocalZFSReceipt) { r.Protocol = "garm-tier2-zfs-ssh-read-only/v1" },
		func(r *tier2LocalZFSReceipt) { r.TargetID = "server2" },
		func(r *tier2LocalZFSReceipt) { r.TargetHostSHA256 = strings.Repeat("4", 64) },
		func(r *tier2LocalZFSReceipt) { r.MachineIDSHA256 = strings.Repeat("0", 64) },
		func(r *tier2LocalZFSReceipt) { r.ExecutableSHA256 = strings.Repeat("4", 63) },
		func(r *tier2LocalZFSReceipt) { r.ExpiresUnixMS = time.Now().Add(-time.Hour).UnixMilli() },
	} {
		bad := receipt
		mutate(&bad)
		s, err := newTier2ZFSReceiptSource(write(bad), "server1", target)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := s.current(time.Now()); ok {
			t.Fatalf("invalid or cross-target mirror accepted: %+v", bad)
		}
	}
	entry = write(receipt)
	if err := os.Chmod(entry.ZFSProbeReceiptFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, ok := source.current(time.Now()); ok {
		t.Fatal("shared receipt mirror accepted")
	}
	link := entry.ZFSProbeReceiptFile + ".link"
	if err := os.Symlink(entry.ZFSProbeReceiptFile, link); err != nil {
		t.Fatal(err)
	}
	entry.ZFSProbeReceiptFile = link
	alias, err := newTier2ZFSReceiptSource(entry, "server1", target)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := alias.current(time.Now()); ok {
		t.Fatal("symlink receipt mirror accepted")
	}
}

func TestTier2ZFSProbeCanFollowPrerequisiteReviewAndWithholdsWithdrawnEvidence(t *testing.T) {
	entry, target, _, _ := tier2ZFSLocalReceiptFixture(t)
	entry.BridgeEvidence = &incusSetupBridgeEvidence{}
	source, err := newTier2ZFSReceiptSource(entry, "server1", target)
	if err != nil || source == nil {
		t.Fatalf("passive probe cannot compose with bridge review: %v", err)
	}
	evidence := incussetup.Tier2StorageProbeEvidence{Tools: "present", Module: "loaded", Imported: "unavailable", Importables: "not_observed"}
	fixed := func(ctx context.Context, policy incussetup.Tier2StorageProbePolicy, allow func(context.Context) bool) incussetup.Tier2StorageProbeEvidence {
		if !allow(ctx) || policy.ReceiptSHA256 != entry.ZFSProbeReceiptSHA256 {
			t.Fatal("probe lost current receipt scope")
		}
		return evidence
	}
	if got := source.observe(t.Context(), fixed); got != evidence {
		t.Fatalf("current passive evidence lost: %+v", got)
	}
	if got := source.observe(t.Context(), func(ctx context.Context, policy incussetup.Tier2StorageProbePolicy, allow func(context.Context) bool) incussetup.Tier2StorageProbeEvidence {
		response := fixed(ctx, policy, allow)
		if err := os.Remove(entry.ZFSProbeReceiptFile); err != nil {
			t.Fatal(err)
		}
		return response
	}); got != (incussetup.Tier2StorageProbeEvidence{}) {
		t.Fatalf("withdrawn passive evidence published: %+v", got)
	}
}

func TestTier2ZFSProbeReceiptDispatchesJustOneAuthorizedPathAndNoFallback(t *testing.T) {
	entry, target, _, _ := tier2ZFSLocalReceiptFixture(t)
	source, err := newTier2ZFSReceiptSource(entry, "server1", target)
	if err != nil {
		t.Fatal(err)
	}
	stock, fixed := 0, 0
	fail := errors.New("fixture fixed path unavailable after attempt")
	inspect := source.inspect(
		func(_ context.Context, prev *incussetup.Report) (incussetup.Report, error) {
			stock++
			if prev != nil {
				t.Fatal("inspection received an apply report")
			}
			return incussetup.Report{State: "configured"}, nil
		},
		func(ctx context.Context, policy incussetup.Tier2StorageProbePolicy, stillAuthorized func(context.Context) bool) (incussetup.Report, incussetup.Tier2StorageProbeEvidence, error) {
			fixed++
			if !stillAuthorized(ctx) {
				t.Error("exact receipt was not current")
			}
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > tier2ZFSInspectBudget ||
				policy.ReceiptSHA256 != entry.ZFSProbeReceiptSHA256 {
				t.Error("wrong policy or no upper deadline")
			}
			return incussetup.Report{}, incussetup.Tier2StorageProbeEvidence{}, fail
		},
	)
	if _, _, err := inspect(t.Context()); !errors.Is(err, fail) || stock != 0 || fixed != 1 {
		t.Fatalf("an unavailable fixed attempt fell back: %v ordinary=%d fixed=%d", err, stock, fixed)
	}
	if err := os.Remove(entry.ZFSProbeReceiptFile); err != nil {
		t.Fatal(err)
	}
	if report, evidence, err := inspect(t.Context()); err != nil || report.State != "configured" ||
		evidence != (incussetup.Tier2StorageProbeEvidence{}) || stock != 1 || fixed != 1 {
		t.Fatalf("a withdrawn mirror reached the fixed receiver: %v ordinary=%d fixed=%d", err, stock, fixed)
	}
}

func TestTier2ZFSProbeReceiptWithdrawalDuringOrdinaryInspectWithholdsFixedCommand(t *testing.T) {
	entry, target, _, _ := tier2ZFSLocalReceiptFixture(t)
	source, err := newTier2ZFSReceiptSource(entry, "server1", target)
	if err != nil {
		t.Fatal(err)
	}
	fixed := 0
	inspect := source.inspect(
		func(_ context.Context, prev *incussetup.Report) (incussetup.Report, error) {
			t.Fatal("fixed orchestration re-ran ordinary inspection")
			return incussetup.Report{}, nil
		},
		func(ctx context.Context, _ incussetup.Tier2StorageProbePolicy, allow func(context.Context) bool) (incussetup.Report, incussetup.Tier2StorageProbeEvidence, error) {
			if !allow(ctx) {
				t.Fatal("fixture acquisition unexpectedly denied")
			}
			// Simulate withdrawal after the ordinary Incus report or SSH
			// handshake but before the fixed transport dispatch.
			if err := os.Remove(entry.ZFSProbeReceiptFile); err != nil {
				t.Fatal(err)
			}
			if allow(ctx) {
				fixed++
			}
			return incussetup.Report{State: "configured"}, incussetup.Tier2StorageProbeEvidence{}, nil
		},
	)
	if _, evidence, err := inspect(t.Context()); err != nil || fixed != 0 ||
		evidence != (incussetup.Tier2StorageProbeEvidence{}) {
		t.Fatalf("withdrawn receipt reached command: %v calls=%d", err, fixed)
	}
}

func TestTier2ZFSProbeReceiptWithdrawalDuringReadWithholdsPassiveEvidence(t *testing.T) {
	entry, target, _, _ := tier2ZFSLocalReceiptFixture(t)
	source, err := newTier2ZFSReceiptSource(entry, "server1", target)
	if err != nil {
		t.Fatal(err)
	}
	inspect := source.inspect(
		func(context.Context, *incussetup.Report) (incussetup.Report, error) {
			t.Fatal("unexpected ordinary fallback")
			return incussetup.Report{}, nil
		},
		func(ctx context.Context, _ incussetup.Tier2StorageProbePolicy, allow func(context.Context) bool) (incussetup.Report, incussetup.Tier2StorageProbeEvidence, error) {
			if !allow(ctx) {
				t.Fatal("fixture initially authorized")
			}
			if err := os.Remove(entry.ZFSProbeReceiptFile); err != nil {
				t.Fatal(err)
			}
			return incussetup.Report{State: "pristine"}, incussetup.Tier2StorageProbeEvidence{
				Tools: "present", Module: "loaded", Imported: "unavailable", Importables: "not_observed",
			}, nil
		},
	)
	report, passive, err := inspect(t.Context())
	if err != nil || report.State != "pristine" || passive != (incussetup.Tier2StorageProbeEvidence{}) {
		t.Fatal("withdrawn passive evidence was published or diagnosis lost", err)
	}
}
