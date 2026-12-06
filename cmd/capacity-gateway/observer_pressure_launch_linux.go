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
	// This composer can prepare only a current-pressure owner. Refuse a
	// positive policy before opening even the observer configuration.
	if input.historyRetention != 0 || input.bundle == nil || !observerPressureAuthorityLive(input.bundle.authority) ||
		len(input.manifest) == 0 || len(input.manifest) > maxObserverPressureManifestBytes ||
		len(input.envelope) == 0 || len(input.envelope) > maxObserverPressureDeploymentEnvelopeBytes {
		return nil, gatewayrpc.ErrConfiguration
	}
	config, digest, err := readObserverDashboardConfigSnapshot(configPath)
	if err != nil {
		return nil, err
	}
	pressure, frozen, err := prepareSignedObserverPressurePilotWithBundle(input.manifest, input.envelope, digest, input.bundle, input.trust)
	if err != nil || pressure == nil || !pressure.live() {
		return nil, gatewayrpc.ErrConfiguration
	}
	return &dormantObserverPressureLaunch{config: config, pressure: pressure, reservations: frozen.reservations}, nil
}
