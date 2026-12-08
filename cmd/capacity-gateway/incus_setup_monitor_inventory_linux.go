//go:build linux

package main

import (
	"context"
	"regexp"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"golang.org/x/crypto/ssh"
)

// The restricted inventory transport can diagnose an existing or partial
// host even when it has no prepared-image receipt or signed health roster.
type setupMonitorInventoryConfig struct {
	ProbeCredentialAlias string `json:"probe_credential_alias"`
	ProbeReceiptFile     string `json:"probe_receipt_file"`
	ProbeReceiptSHA256   string `json:"probe_receipt_sha256"`
	CollectorSHA256      string `json:"collector_artifact_sha256"`
	MachineIDSHA256      string `json:"machine_id_sha256"`
	BootID               string `json:"boot_id"`
}

var setupMonitorBootID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func (cfg setupMonitorInventoryConfig) monitorObserver(id string, target incussetup.Target, key ssh.Signer, resolve func(context.Context) (ssh.Signer, error)) (func(context.Context, string, incussetup.Target, incussetup.Report) incussetup.Tier2MonitorReview, error) {
	policy := incussetup.Tier2MonitorProbePolicy{ReceiptSHA256: cfg.ProbeReceiptSHA256}
	if key == nil || key.PublicKey().Type() != ssh.KeyAlgoED25519 || resolve == nil || !policy.Valid() ||
		!admission.ValidOnboardingProfileID(cfg.ProbeCredentialAlias) || !validMonitorCommissioningPath(cfg.ProbeReceiptFile) ||
		!observerDashboardTLSPeerPin(cfg.CollectorSHA256) || !observerDashboardTLSPeerPin(cfg.MachineIDSHA256) ||
		!setupMonitorBootID.MatchString(cfg.BootID) || cfg.BootID == "00000000-0000-0000-0000-000000000000" {
		return nil, adminview.ErrConfiguration
	}
	keyPin := ssh.FingerprintSHA256(key.PublicKey())
	hostPin, ok := target.Tier2MonitorProbeHostSHA256(id, keyPin)
	if !ok {
		return nil, adminview.ErrConfiguration
	}
	pin := incussetup.Tier2MonitorTarget{HostID: id, MachineIDSHA256: cfg.MachineIDSHA256, BootID: cfg.BootID,
		Collector: incussetup.Tier2PressureCollector, ArtifactSHA256: cfg.CollectorSHA256, Activation: incussetup.Tier2MonitorFixedSSH}
	sources := incussetup.Tier2MonitorSources{Inventory: func(ctx context.Context, scope incussetup.Tier2MonitorTarget) (incussetup.Tier2MonitorInventory, error) {
		current := func(ctx context.Context) bool {
			return ctx.Err() == nil && currentTier2MonitorProbeReceipt(cfg.ProbeReceiptFile, cfg.ProbeReceiptSHA256, id, hostPin, time.Now())
		}
		if !current(ctx) {
			return incussetup.Tier2MonitorInventory{}, adminview.ErrConfiguration
		}
		signer, err := resolve(ctx)
		if err != nil || signer == nil || ssh.FingerprintSHA256(signer.PublicKey()) != keyPin {
			return incussetup.Tier2MonitorInventory{}, adminview.ErrConfiguration
		}
		return target.InspectTier2MonitorWithSSHProbeGuarded(ctx, signer, id, scope, policy, current)
	}}
	return func(ctx context.Context, requested string, _ incussetup.Target, _ incussetup.Report) incussetup.Tier2MonitorReview {
		if requested != id {
			return incussetup.Tier2MonitorReview{}
		}
		return incussetup.InspectTier2Monitor(ctx, pin, sources)
	}, nil
}
