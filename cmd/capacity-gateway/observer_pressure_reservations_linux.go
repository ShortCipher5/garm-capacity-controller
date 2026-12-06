//go:build linux

package main

import (
	"crypto/sha256"
	"sort"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

type observerPressureReservationRole uint8

const (
	pressureReservedDashboardTLSLocal observerPressureReservationRole = iota + 1
	pressureReservedDashboardTLSPeer
	pressureReservedInventorySSHPeer
	pressureReservedInventorySSHSigner
	pressureReservedStockIncusDaemon
	pressureReservedStockIncusClient
)

type observerPressureReservationSlot struct {
	id   string
	role observerPressureReservationRole
	// Host and connection are required only for an existing Incus role.
	// They identify the independently reviewed enrollment reference.
	host, connection string
}

type observerPressureReservationConfigured struct {
	slot observerPressureReservationSlot
	// Alias is the exact configured key reference, when one exists. A
	// configured pin, if present, is an additional check, not evidence.
	alias, configuredPin string
}

type observerPressureReservationEvidence struct {
	slot       observerPressureReservationSlot
	alias, pin string
}

// observerPressureReservationTopology is supplied by a trusted deployment
// inspector that independently enumerated every active credential position.
// Completeness includes an explicit empty inventory for an unused surface.
// No inspector or evidence collector is implemented here.
type observerPressureReservationTopology struct {
	dashboardComplete, inventoryComplete, stockComplete bool
	configured                                          []observerPressureReservationConfigured
}

type observerPressureReservationSnapshot struct {
	pins, aliases []string
	claims        map[string][]observerPressureReservationSlot
	claimAliases  map[observerPressureReservationSlot]string
}

func assembleObserverPressureReservations(topology observerPressureReservationTopology, proof []observerPressureReservationEvidence) (observerPressureReservationSnapshot, error) {
	bad := gatewayrpc.ErrConfiguration
	if !topology.dashboardComplete || !topology.inventoryComplete || !topology.stockComplete ||
		len(topology.configured) > maxObserverPressureReserved || len(proof) != len(topology.configured) {
		return observerPressureReservationSnapshot{}, bad
	}
	known := make(map[observerPressureReservationSlot]observerPressureReservationConfigured, len(topology.configured))
	ids := make(map[string]bool, len(topology.configured))
	for _, c := range topology.configured {
		s := c.slot
		if !observerPressureID.MatchString(s.id) || ids[s.id] ||
			s.role < pressureReservedDashboardTLSLocal || s.role > pressureReservedStockIncusClient ||
			len(c.alias) > 256 || strings.TrimSpace(c.alias) != c.alias ||
			(c.configuredPin != "" && !observerPressurePin(c.configuredPin)) {
			return observerPressureReservationSnapshot{}, bad
		}
		incus := s.role == pressureReservedStockIncusDaemon || s.role == pressureReservedStockIncusClient
		if (incus && (!observerPressureHostID.MatchString(s.host) || !observerPressureID.MatchString(s.connection))) ||
			(!incus && (s.host != "" || s.connection != "")) ||
			(s.role == pressureReservedInventorySSHSigner && c.alias == "") {
			return observerPressureReservationSnapshot{}, bad
		}
		known[s] = c
		ids[s.id] = true
	}
	out := observerPressureReservationSnapshot{
		pins: make([]string, 0, len(proof)), aliases: make([]string, 0, len(proof)),
		claims:       make(map[string][]observerPressureReservationSlot, len(proof)),
		claimAliases: make(map[observerPressureReservationSlot]string, len(proof)),
	}
	aliases := make(map[string]string, len(proof))
	for _, p := range proof {
		c, exists := known[p.slot]
		if !exists || c.alias != p.alias || !observerPressurePin(p.pin) ||
			(c.configuredPin != "" && c.configuredPin != p.pin) {
			return observerPressureReservationSnapshot{}, bad
		}
		delete(known, p.slot)
		if p.alias != "" {
			if previous, exists := aliases[p.alias]; exists && previous != p.pin {
				return observerPressureReservationSnapshot{}, bad
			}
			aliases[p.alias] = p.pin
		}
		out.claims[p.pin] = append(out.claims[p.pin], p.slot)
		out.claimAliases[p.slot] = p.alias
	}
	for pin := range out.claims {
		out.pins = append(out.pins, pin)
	}
	for alias := range aliases {
		out.aliases = append(out.aliases, alias)
	}
	sort.Strings(out.pins)
	sort.Strings(out.aliases)
	return out, nil
}

// preflightManifest combines the existing parser/freezer with the stricter
// Incus reservation rule: a previously claimed key may be used only for the
// same existing role and exact enrolled host/connection. The manifest digest,
// host set and clock are still independently supplied. This grants no live
// authority, performs no reads/dials, and is intentionally not used at startup.
func (s observerPressureReservationSnapshot) preflightManifest(raw []byte, digest [sha256.Size]byte, approvedHosts []string, now time.Time) ([]observerPressureCohort, error) {
	cohorts, _, err := s.preflightManifestByPolicy(raw, digest, approvedHosts, now, false)
	return cohorts, err
}

func (s observerPressureReservationSnapshot) preflightManifestByPolicy(raw []byte, digest [sha256.Size]byte, approvedHosts []string, now time.Time, allowV2 bool) ([]observerPressureCohort, time.Duration, error) {
	if s.claims == nil {
		return nil, 0, gatewayrpc.ErrConfiguration
	}
	cohorts, retention, err := validateObserverPressureManifest(raw, observerPressureManifestApproval{
		digest: digest, hosts: approvedHosts, reservedSPKIs: s.pins, reservedAliases: s.aliases,
	}, now, allowV2)
	if err != nil {
		return nil, 0, err
	}
	for _, c := range cohorts {
		e := c.monitoring.Enrollment
		if !s.permitsExistingIncus(e.DaemonSPKISHA256, pressureReservedStockIncusDaemon, e.HostID, e.ConnectionID) ||
			!s.permitsExistingIncus(e.IncusClientSPKISHA256, pressureReservedStockIncusClient, e.HostID, e.ConnectionID) {
			return nil, 0, gatewayrpc.ErrConfiguration
		}
	}
	return cohorts, retention, nil
}

func (s observerPressureReservationSnapshot) permitsExistingIncus(pin string, role observerPressureReservationRole, host, connection string) bool {
	claims := s.claims[pin]
	if len(claims) == 0 {
		return true
	}
	exact := false
	for _, claim := range claims {
		if claim.role != role {
			return false
		}
		if claim.host == host && claim.connection == connection {
			exact = true
		} else if role == pressureReservedStockIncusDaemon {
			// A physical daemon key is not shared across enrollments.
			return false
		}
	}
	return exact
}
