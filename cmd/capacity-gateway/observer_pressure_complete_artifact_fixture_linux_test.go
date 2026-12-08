//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func completeObserverPressureArtifactFixture(t *testing.T, bundle *observerPressurePilotApprovalBundle, config [32]byte, proof []observerPressureReservationEvidence) []byte {
	t.Helper()
	empty := *bundle
	empty.reservations = combinedObserverPressureReservationsFixture(t, nil)
	var wire observerPressureSignedBundleV2
	if err := json.Unmarshal(observerPressureCanonicalArtifactFixture(t, &empty, config), &wire); err != nil {
		t.Fatal(err)
	}
	for _, p := range proof {
		wire.Claims = append(wire.Claims, observerPressureSignedReservationClaim{
			Pin: p.pin, ID: p.slot.id, Role: p.slot.role, Host: p.slot.host, Connection: p.slot.connection, Alias: p.alias,
		})
	}
	sort.Slice(wire.Claims, func(i, j int) bool {
		a, b := wire.Claims[i], wire.Claims[j]
		return a.Pin < b.Pin || (a.Pin == b.Pin && a.ID < b.ID)
	})
	wire.ReservedPins = sortedObserverPressureStrings(bundle.reservations.pins)
	wire.ReservedAliases = sortedObserverPressureStrings(bundle.reservations.aliases)
	body, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestPreparedObserverStartupVerifiesCompleteProtectedArtifactFixture(t *testing.T) {
	manifest, bundle, _, expiry := observerPressurePreparedBundleFixture(t)
	config := observerDashboardTLSStageFixture(t)
	inventory, _ := observerDashboardSSHStageFixture(t)
	config.WholeHosts, config.WholeHostKeyFiles = inventory.WholeHosts, inventory.WholeHostKeyFiles
	proof := combinedObserverPressureApprovalFixture(t, config)
	bundle.reservations = combinedObserverPressureReservationsFixture(t, proof)
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{88}, ed25519.SeedSize))
	envelope, trust := signObserverPressureBundleFixture(t, bundle, digest, key, expiry)
	topology := completeObserverPressureArtifactFixture(t, bundle, digest, proof)
	root := t.TempDir()
	write := func(name string, body []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	configPath := write("config.json", body)
	paths := map[string]string{
		observerPressureDeploymentEnvelopePath: write("envelope.json", envelope),
		observerPressureDeploymentBundlePath:   write("topology.json", topology),
		observerPressureDeploymentManifestPath: write("manifest.json", manifest),
	}
	load := func(b *observerPressurePilotApprovalBundle, actual [32]byte) (*observerSignedPressureLaunchInput, error) {
		return loadObserverPressureDeploymentArtifacts(b, actual, trust, func(path string, limit int64) ([]byte, error) {
			mapped, ok := paths[path]
			if !ok {
				t.Fatalf("unexpected protected artifact path: %q", path)
			}
			return securefiles.Read(mapped, limit)
		}, time.Now)
	}
	base, err := prepareCurrentObserverPressureCandidate(configPath, bundle, load)
	if err != nil || base == nil {
		t.Fatalf("complete signed protected artifacts refused: %v", err)
	}
	prepared, err := prepareSignedObserverPressureStartupFromDormant(t.Context(), base)
	if err != nil || prepared == nil || !prepared.tls.matches(config) || !prepared.ssh.matches(config) {
		t.Fatalf("startup did not bind independently approved TLS and SSH: %v", err)
	}
	// Same logical claims, different file bytes. Exact verification must
	// reject the detached replacement before using credential paths in it.
	write("topology.json", append(bytes.Clone(topology), '\n'))
	if got, err := prepareCurrentObserverPressureCandidate(configPath, bundle, load); got != nil || err == nil {
		t.Fatal("detached bytes changed without authorization")
	}
}
