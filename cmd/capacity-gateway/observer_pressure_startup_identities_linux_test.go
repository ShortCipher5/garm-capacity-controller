//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func combinedObserverPressureApprovalFixture(t *testing.T, c observerDashboardConfig) []observerPressureReservationEvidence {
	t.Helper()
	tls, err := prepareObserverDashboardTLS(c)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := prepareObserverDashboardSSH(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	// In this disposable fixture only, derive a synthetic independent
	// approval from setup. The production matcher does not generate claims.
	var proof []observerPressureReservationEvidence
	for _, row := range tls.identities() {
		proof = append(proof, observerPressureReservationEvidence{slot: observerPressureTLSSlot(row.slot, false), pin: row.localPin})
		if row.expectedPeerPin != "" {
			proof = append(proof, observerPressureReservationEvidence{slot: observerPressureTLSSlot(row.slot, true), pin: row.expectedPeerPin})
		}
	}
	for _, row := range inventory.identities() {
		proof = append(proof, row.localSigner, observerPressureReservationEvidence{slot: row.peerSlot, pin: row.expectedPeerPin})
	}
	return proof
}

func combinedObserverPressureReservationsFixture(t *testing.T, proof []observerPressureReservationEvidence) observerPressureReservationSnapshot {
	t.Helper()
	topology := observerPressureReservationTopology{dashboardComplete: true, inventoryComplete: true, stockComplete: true}
	for _, p := range proof {
		topology.configured = append(topology.configured, observerPressureReservationConfigured{slot: p.slot, alias: p.alias, configuredPin: p.pin})
	}
	snapshot, err := assembleObserverPressureReservations(topology, proof)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestObserverPressureStartupJoinsAllActualAndExpectedPositions(t *testing.T) {
	raw, bundle, withdraw, expiry := observerPressurePreparedBundleFixture(t)
	config := observerDashboardTLSStageFixture(t)
	inventory, _ := observerDashboardSSHStageFixture(t)
	config.WholeHosts, config.WholeHostKeyFiles = inventory.WholeHosts, inventory.WholeHostKeyFiles
	proof := combinedObserverPressureApprovalFixture(t, config)
	configBytes, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "observer.json")
	if err := os.WriteFile(path, configBytes, 0600); err != nil {
		t.Fatal(err)
	}
	configDigest := sha256.Sum256(configBytes)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{88}, ed25519.SeedSize))
	input := func(proof []observerPressureReservationEvidence) *observerSignedPressureLaunchInput {
		bundle.reservations = combinedObserverPressureReservationsFixture(t, proof)
		wire, trust := signObserverPressureBundleFixture(t, bundle, configDigest, key, expiry)
		return &observerSignedPressureLaunchInput{manifest: raw, envelope: wire, bundle: bundle, trust: trust}
	}
	launch, err := prepareSignedObserverPressureWithStartupIdentities(t.Context(), path, input(proof))
	if err != nil || launch == nil || !launch.tls.matches(config) || !launch.ssh.matches(config) ||
		launch.base.pressure.addon.(*reviewedObserverPressureAddon).runtime.started.Load() {
		t.Fatalf("complete approved roster failed dormant preparation: %v", err)
	}
	for _, name := range []string{"missing", "extra", "changed signer alias", "changed configured peer", "changed loaded leaf"} {
		t.Run(name, func(t *testing.T) {
			p := append([]observerPressureReservationEvidence(nil), proof...)
			switch name {
			case "missing":
				p = p[:len(p)-1]
			case "extra":
				p = append(p, observerPressureReservationEvidence{slot: observerPressureReservationSlot{id: "unconfigured", role: pressureReservedInventorySSHPeer},
					pin: observerPressureReviewerPin(observerPressureFixturePublicKey(120))})
			case "changed signer alias", "changed configured peer", "changed loaded leaf":
				for i, row := range p {
					if name == "changed signer alias" && row.slot.role == pressureReservedInventorySSHSigner {
						p[i].alias = "wrong-alias"
						break
					}
					if (name == "changed configured peer" && row.slot.role == pressureReservedDashboardTLSPeer) ||
						(name == "changed loaded leaf" && row.slot.role == pressureReservedDashboardTLSLocal) {
						p[i].pin = observerPressureReviewerPin(observerPressureFixturePublicKey(120))
						break
					}
				}
			}
			if got, err := prepareSignedObserverPressureWithStartupIdentities(t.Context(), path, input(p)); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatal("incorrect but signed reservation positions did not fail closed")
			}
		})
	}
	in := input(proof)
	withdraw()
	if err := runExplicitSignedObserverPressure(t.Context(), path, in, nil); !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("withdrawn launch did not refuse before listener construction")
	}
	if got, err := prepareSignedObserverPressureWithStartupIdentities(t.Context(), "missing", nil); got != nil || err != nil {
		t.Fatal("omission entered explicit startup")
	}
}

func TestSignedObserverPressureBundleBindsReservationAliasToExactSlot(t *testing.T) {
	_, bundle, _, _ := observerPressurePreparedBundleFixture(t)
	proof := []observerPressureReservationEvidence{
		{slot: observerPressureReservationSlot{id: "inventory-signer-one", role: pressureReservedInventorySSHSigner},
			alias: "one", pin: observerPressureReviewerPin(observerPressureFixturePublicKey(41))},
		{slot: observerPressureReservationSlot{id: "inventory-signer-two", role: pressureReservedInventorySSHSigner},
			alias: "two", pin: observerPressureReviewerPin(observerPressureFixturePublicKey(42))},
	}
	config := sha256.Sum256([]byte("test"))
	bundle.reservations = combinedObserverPressureReservationsFixture(t, proof)
	_, original, err := freezeObserverPressureSignedBundle(bundle, config)
	if err != nil {
		t.Fatal(err)
	}
	proof[0].alias, proof[1].alias = proof[1].alias, proof[0].alias
	bundle.reservations = combinedObserverPressureReservationsFixture(t, proof)
	_, changed, err := freezeObserverPressureSignedBundle(bundle, config)
	if err != nil || changed == original {
		t.Fatal("signed canonical bundle did not retain exact per-role aliases")
	}
}
