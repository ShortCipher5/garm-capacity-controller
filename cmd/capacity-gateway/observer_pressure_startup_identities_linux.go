//go:build linux

package main

import (
	"context"
	"net"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

type observerPressureStartupPosition struct {
	pin, alias string
}

func observerPressureTLSSlot(slot observerDashboardTLSSlot, peer bool) observerPressureReservationSlot {
	role, suffix := pressureReservedDashboardTLSLocal, "local"
	if peer {
		role, suffix = pressureReservedDashboardTLSPeer, "peer"
	}
	id := "observer-tls-" + string(slot.role) + "-" + suffix
	if slot.id != "" {
		id += "-" + slot.id
	}
	return observerPressureReservationSlot{id: id, role: role}
}

// matchObserverPressureStartupPositions compares every launcher-owned
// active position with the exact detached signed reservation snapshot.
// Expected peer pins are compared with independent approval, not presented
// as measurements; the ordinary transports still authenticate those peers
// at use. Existing stock Incus claims remain separately proven inputs, not
// positions this standalone observer can discover or complete.
func matchObserverPressureStartupPositions(approved observerPressureReservationSnapshot, tls *observerDashboardTLSSnapshot, inventory *observerDashboardSSHSnapshot) error {
	bad := gatewayrpc.ErrConfiguration
	if tls == nil || len(tls.credentials) < 2 || inventory == nil || approved.claimAliases == nil {
		return bad
	}
	expected := make(map[observerPressureReservationSlot]observerPressureStartupPosition)
	add := func(slot observerPressureReservationSlot, pin, alias string) bool {
		if _, exists := expected[slot]; exists || !observerPressurePin(pin) {
			return false
		}
		expected[slot] = observerPressureStartupPosition{pin: pin, alias: alias}
		return true
	}
	for _, identity := range tls.identities() {
		if !add(observerPressureTLSSlot(identity.slot, false), identity.localPin, "") {
			return bad
		}
		if identity.slot.role != observerTLSDashboard &&
			!add(observerPressureTLSSlot(identity.slot, true), identity.expectedPeerPin, "") {
			return bad
		}
	}
	for _, identity := range inventory.identities() {
		local := identity.localSigner
		if !add(local.slot, local.pin, local.alias) || !add(identity.peerSlot, identity.expectedPeerPin, "") {
			return bad
		}
	}

	for pin, slots := range approved.claims {
		for _, slot := range slots {
			switch slot.role {
			case pressureReservedStockIncusDaemon, pressureReservedStockIncusClient:
				continue
			case pressureReservedDashboardTLSLocal, pressureReservedDashboardTLSPeer,
				pressureReservedInventorySSHSigner, pressureReservedInventorySSHPeer:
				want, ok := expected[slot]
				alias, claimed := approved.claimAliases[slot]
				if !ok || !claimed || pin != want.pin || alias != want.alias {
					return bad
				}
				delete(expected, slot)
			default:
				return bad
			}
		}
	}
	if len(expected) != 0 {
		return bad
	}
	return nil
}

type preparedSignedObserverPressureLaunch struct {
	base      *dormantObserverPressureLaunch
	tls       *observerDashboardTLSSnapshot
	ssh       *observerDashboardSSHSnapshot
	timestamp *observerDashboardTimestampRoute
}

// prepareSignedObserverPressureWithStartupIdentities authenticates the
// explicit externally provided bundle before loading protected ordinary
// credentials, then binds every active ordinary TLS/SSH identity without
// doing any remote operation. No unsigned or partial fallback is allowed.
func prepareSignedObserverPressureWithStartupIdentities(ctx context.Context, configPath string, input *observerSignedPressureLaunchInput) (*preparedSignedObserverPressureLaunch, error) {
	if input == nil {
		return nil, nil
	}
	bad := gatewayrpc.ErrConfiguration
	if ctx == nil || ctx.Err() != nil {
		return nil, bad
	}
	base, err := preflightSignedObserverPressureLaunch(configPath, input)
	if err != nil {
		return nil, err
	}
	return prepareSignedObserverPressureStartupFromDormant(ctx, base)
}

// Bind the ordinary loaded TLS and SSH identities to the exact claims in
// the already prepared launch, without reopening the configuration path.
func prepareSignedObserverPressureStartupFromDormant(ctx context.Context, base *dormantObserverPressureLaunch) (*preparedSignedObserverPressureLaunch, error) {
	bad := gatewayrpc.ErrConfiguration
	if ctx == nil || ctx.Err() != nil || base == nil || !base.pressure.live() {
		return nil, bad
	}
	owner, release, ok := base.pressure.ownerContext(ctx)
	if !ok {
		return nil, bad
	}
	defer release()
	tls, err := prepareObserverDashboardTLS(base.config)
	if err != nil || owner.Err() != nil || !tls.matches(base.config) {
		return nil, bad
	}
	inventory, err := prepareObserverDashboardSSH(owner, base.config)
	if err != nil || !inventory.matches(base.config) || matchObserverPressureStartupPositions(base.reservations, tls, inventory) != nil ||
		owner.Err() != nil {
		return nil, bad
	}
	return &preparedSignedObserverPressureLaunch{base: base, tls: tls, ssh: inventory}, nil
}

// runExplicitSignedObserverPressure is available only to a future
// independent installed launcher with injected trust. No mode or CLI calls
// it. Failure returns before serving; a withdrawn or expired authorization
// ends this explicitly isolated observer rather than falling back to default.
func runExplicitSignedObserverPressure(shutdown context.Context, configPath string, input *observerSignedPressureLaunchInput, listener net.Listener) error {
	if listener != nil {
		return gatewayrpc.ErrConfiguration
	}
	launch, err := prepareSignedObserverPressureWithStartupIdentities(shutdown, configPath, input)
	if err != nil {
		return err
	}
	return servePreparedSignedObserverPressure(shutdown, launch, listener)
}

// Both dormant preparation routes must pass the same identity checks before
// calling this serving boundary. Keep caller-supplied listeners disallowed.
func servePreparedSignedObserverPressure(shutdown context.Context, launch *preparedSignedObserverPressureLaunch, listener net.Listener) error {
	if listener != nil || launch == nil || launch.base == nil {
		return gatewayrpc.ErrConfiguration
	}
	owner, release, ok := launch.base.pressure.ownerContext(shutdown)
	if !ok {
		return gatewayrpc.ErrConfiguration
	}
	defer release()
	return serveObserverDashboardWithTimestamp(owner, launch.base.config, listener, launch.base.pressure, launch.tls, launch.ssh, launch.timestamp)
}

// runCurrentObserverPressureFromFiles is an explicit, dormant composition.
// The caller supplies an independent approved topology and owner epoch.
// No installed mode or CLI calls it.
func runCurrentObserverPressureFromFiles(shutdown context.Context, configPath string, bundle *observerPressurePilotApprovalBundle) error {
	if shutdown == nil || shutdown.Err() != nil {
		return gatewayrpc.ErrConfiguration
	}
	base, err := prepareCurrentObserverPressureFromFiles(configPath, bundle)
	if err != nil {
		return err
	}
	launch, err := prepareSignedObserverPressureStartupFromDormant(shutdown, base)
	if err != nil {
		return err
	}
	return servePreparedSignedObserverPressure(shutdown, launch, nil)
}
