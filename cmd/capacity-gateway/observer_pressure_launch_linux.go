//go:build linux

package main

import (
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

// observerSignedPressureLaunchInput must come from an independent deployment
// boundary. None of its authorization inputs are fields of observer config.
type observerSignedPressureLaunchInput struct {
	manifest []byte
	envelope []byte
	bundle   *observerPressurePilotApprovalBundle
	trust    observerPressureDeploymentTrust
	// Verified by the policy-aware artifact loader; never read from config.
	historyRetention time.Duration
}

// dormantObserverPressureLaunch keeps the exact normally decoded observer
// config paired with its prepared authorized pressure add-on. It is not a
// serving capability: ordinary observer TLS and legacy inventory key files
// remain separate, and their actual loaded identities are not proved here.
type dormantObserverPressureLaunch struct {
	config       observerDashboardConfig
	pressure     *authorizedObserverPressureAddon
	reservations observerPressureReservationSnapshot
}

// preflightSignedObserverPressureLaunch performs no bind, acquisition or
// network dial. Only omission stays disabled without reading anything;
// explicit but refused opt-in returns an error, never a degraded fallback.
// The existing CLI does not call this preflight.
func preflightSignedObserverPressureLaunch(configPath string, input *observerSignedPressureLaunchInput) (*dormantObserverPressureLaunch, error) {
	if input == nil {
		return nil, nil
	}
	if !currentObserverPressureInputReady(input) {
		return nil, gatewayrpc.ErrConfiguration
	}
	snapshot, err := readSignedObserverConfig(configPath)
	if err != nil {
		return nil, err
	}
	return preflightSignedObserverPressureSnapshot(snapshot, input)
}

// signedObserverConfig pairs the digest and normal parse from one protected
// read. Keep the pair private; neither part is an independent assertion.
type signedObserverConfig struct {
	config observerDashboardConfig
	digest [32]byte
}

func readSignedObserverConfig(path string) (*signedObserverConfig, error) {
	config, digest, err := readObserverDashboardConfigSnapshot(path)
	if err != nil {
		return nil, err
	}
	return &signedObserverConfig{config: config, digest: digest}, nil
}

func preflightSignedObserverPressureSnapshot(snapshot *signedObserverConfig, input *observerSignedPressureLaunchInput) (*dormantObserverPressureLaunch, error) {
	if input == nil {
		return nil, nil
	}
	if snapshot == nil || !currentObserverPressureInputReady(input) {
		return nil, gatewayrpc.ErrConfiguration
	}
	pressure, frozen, err := prepareSignedObserverPressurePilotWithBundle(input.manifest, input.envelope, snapshot.digest, input.bundle, input.trust)
	if err != nil || pressure == nil || !pressure.live() {
		return nil, gatewayrpc.ErrConfiguration
	}
	return &dormantObserverPressureLaunch{config: snapshot.config, pressure: pressure, reservations: frozen.reservations}, nil
}

func currentObserverPressureInputReady(input *observerSignedPressureLaunchInput) bool {
	return input != nil && input.bundle != nil && (input.historyRetention == 0 || input.bundle.installed != nil) &&
		observerPressureAuthorityLive(input.bundle.authority) &&
		len(input.manifest) > 0 && len(input.manifest) <= maxObserverPressureManifestBytes &&
		len(input.envelope) > 0 && len(input.envelope) <= maxObserverPressureDeploymentEnvelopeBytes
}
