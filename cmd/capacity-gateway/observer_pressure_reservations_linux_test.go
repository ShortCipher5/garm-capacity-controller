//go:build linux

package main

import (
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func observerPressureReservationFixture(t *testing.T) (observerPressureReservationTopology, []observerPressureReservationEvidence) {
	t.Helper()
	m, _, _ := observerPressureManifestFixture(t)
	e := m.Cohorts[0].Monitoring.Enrollment
	topology := observerPressureReservationTopology{dashboardComplete: true, inventoryComplete: true, stockComplete: true}
	var proof []observerPressureReservationEvidence
	add := func(id string, role observerPressureReservationRole, host, connection, alias, pin string) {
		s := observerPressureReservationSlot{id: id, role: role, host: host, connection: connection}
		topology.configured = append(topology.configured, observerPressureReservationConfigured{slot: s, alias: alias})
		proof = append(proof, observerPressureReservationEvidence{slot: s, alias: alias, pin: pin})
	}
	add("dashboard-local", pressureReservedDashboardTLSLocal, "", "", "", observerPressureDERPin(observerPressureFixturePublicKey(50)))
	add("dashboard-peer", pressureReservedDashboardTLSPeer, "", "", "", observerPressureDERPin(observerPressureFixturePublicKey(51)))
	add("inventory-peer", pressureReservedInventorySSHPeer, "", "", "", observerPressureDERPin(observerPressureFixturePublicKey(52)))
	add("inventory-signer", pressureReservedInventorySSHSigner, "", "", "inventory-key", observerPressureDERPin(observerPressureFixturePublicKey(53)))
	add("stock-daemon", pressureReservedStockIncusDaemon, e.HostID, e.ConnectionID, "", e.DaemonSPKISHA256)
	add("stock-client", pressureReservedStockIncusClient, e.HostID, e.ConnectionID, "incus-key", e.IncusClientSPKISHA256)
	return topology, proof
}

func TestObserverPressureReservationsComposeExactIncusAndRejectUnrelatedUse(t *testing.T) {
	m, a, now := observerPressureManifestFixture(t)
	raw := marshalObserverPressureManifest(t, m)
	for name, change := range map[string]func(*observerPressureReservationTopology, []observerPressureReservationEvidence){
		"exact": nil,
		"dedicated pressure key already reserved": func(_ *observerPressureReservationTopology, proof []observerPressureReservationEvidence) {
			proof[1].pin = m.Cohorts[0].Transport.Pins.ClientSPKISHA256
		},
		"stock daemon used as dashboard peer": func(_ *observerPressureReservationTopology, proof []observerPressureReservationEvidence) {
			proof[1].pin = proof[4].pin
		},
		"stock daemon wrong connection": func(top *observerPressureReservationTopology, proof []observerPressureReservationEvidence) {
			top.configured[4].slot.connection = "other"
			proof[4].slot.connection = "other"
		},
		"stock client wrong host": func(top *observerPressureReservationTopology, proof []observerPressureReservationEvidence) {
			top.configured[5].slot.host = "other"
			proof[5].slot.host = "other"
		},
		"swapped Incus roles": func(_ *observerPressureReservationTopology, proof []observerPressureReservationEvidence) {
			proof[4].pin, proof[5].pin = proof[5].pin, proof[4].pin
		},
	} {
		t.Run(name, func(t *testing.T) {
			top, proof := observerPressureReservationFixture(t)
			if change != nil {
				change(&top, proof)
			}
			snapshot, err := assembleObserverPressureReservations(top, proof)
			if err != nil {
				t.Fatal(err)
			}
			out, err := snapshot.preflightManifest(raw, a.digest, a.hosts, now)
			if change == nil {
				if err != nil || len(out) != 2 {
					t.Fatalf("valid exact Incus references refused: %v", err)
				}
			} else if out != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatal("unrelated reservation was reused")
			}
		})
	}
}

func TestObserverPressureReservationsRefuseIncompleteMismatchedOrUnknownEvidence(t *testing.T) {
	for name, change := range map[string]func(*observerPressureReservationTopology, *[]observerPressureReservationEvidence){
		"dashboard not scanned": func(top *observerPressureReservationTopology, _ *[]observerPressureReservationEvidence) {
			top.dashboardComplete = false
		},
		"inventory not scanned": func(top *observerPressureReservationTopology, _ *[]observerPressureReservationEvidence) {
			top.inventoryComplete = false
		},
		"stock not scanned": func(top *observerPressureReservationTopology, _ *[]observerPressureReservationEvidence) {
			top.stockComplete = false
		},
		"missing proof": func(_ *observerPressureReservationTopology, proof *[]observerPressureReservationEvidence) {
			*proof = (*proof)[:len(*proof)-1]
		},
		"duplicated proof": func(_ *observerPressureReservationTopology, proof *[]observerPressureReservationEvidence) {
			(*proof)[1] = (*proof)[0]
		},
		"uncaptured signer": func(_ *observerPressureReservationTopology, proof *[]observerPressureReservationEvidence) {
			(*proof)[3].pin = ""
		},
		"unknown slot": func(_ *observerPressureReservationTopology, proof *[]observerPressureReservationEvidence) {
			(*proof)[1].slot.id = "unconfigured"
		},
		"unknown role": func(top *observerPressureReservationTopology, proof *[]observerPressureReservationEvidence) {
			top.configured[1].slot.role = 255
			(*proof)[1].slot.role = 255
		},
		"alias mismatch": func(_ *observerPressureReservationTopology, proof *[]observerPressureReservationEvidence) {
			(*proof)[3].alias = "wrong"
		},
		"pin mismatch": func(top *observerPressureReservationTopology, proof *[]observerPressureReservationEvidence) {
			top.configured[0].configuredPin = (*proof)[1].pin
		},
		"same alias different keys": func(top *observerPressureReservationTopology, proof *[]observerPressureReservationEvidence) {
			top.configured[5].alias = top.configured[3].alias
			(*proof)[5].alias = (*proof)[3].alias
		},
	} {
		t.Run(name, func(t *testing.T) {
			top, proof := observerPressureReservationFixture(t)
			change(&top, &proof)
			if s, err := assembleObserverPressureReservations(top, proof); s.claims != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatal("incomplete or mismatched reservation evidence accepted")
			}
		})
	}
}
