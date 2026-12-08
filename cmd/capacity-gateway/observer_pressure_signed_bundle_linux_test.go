//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func signObserverPressureBundleFixture(t *testing.T, bundle *observerPressurePilotApprovalBundle, config [sha256.Size]byte, key ed25519.PrivateKey, expiry time.Time) ([]byte, observerPressureDeploymentTrust) {
	t.Helper()
	_, digest, err := freezeObserverPressureSignedBundle(bundle, config)
	if err != nil {
		t.Fatal(err)
	}
	auth := observerPressureDeploymentAuthorization{
		Version: observerPressureDeploymentAuthorizationVersion, Deployment: "isolated-unit", Environment: "fixture",
		Epoch: 13, BundleSHA256: hex.EncodeToString(digest[:]),
		NotBeforeUnix: time.Now().Add(-time.Minute).Unix(), ExpiresUnix: expiry.Unix(),
	}
	wire := observerPressureDeploymentSignFixture(t, auth, observerPressureDeploymentSignatureDomain, key)
	trust := observerPressureDeploymentTrust{
		deployment: auth.Deployment, environment: auth.Environment, epoch: auth.Epoch,
		publisher: key.Public().(ed25519.PublicKey), envelopeSHA256: sha256.Sum256(wire),
	}
	return wire, trust
}

func TestSignedObserverPressureBundleUsesExactDetachedInputAndEarlierExpiry(t *testing.T) {
	raw, bundle, _, manifestExpiry := observerPressurePreparedBundleFixture(t)
	config := sha256.Sum256([]byte("observer config A"))
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{87}, ed25519.SeedSize))
	signedExpiry := manifestExpiry.Add(-time.Minute)
	wire, trust := signObserverPressureBundleFixture(t, bundle, config, key, signedExpiry)
	prepared, err := prepareSignedObserverPressurePilot(raw, wire, config, bundle, trust)
	if err != nil || prepared == nil || !prepared.expiry.Equal(signedExpiry) {
		t.Fatalf("valid signed approval did not retain its earlier expiry: %v", err)
	}
	frozen, digest, err := freezeObserverPressureSignedBundle(bundle, config)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(bundle.files.reviewers)
	if _, got, err := freezeObserverPressureSignedBundle(bundle, config); err != nil || got != digest {
		t.Fatal("equivalent roster order changed canonical bytes")
	}
	frozenPath := frozen.files.reviewers[0].tls.CA
	row := &bundle.files.reviewers[0]
	row.tls.CA += ".replacement"
	if frozen.files.reviewers[0].tls.CA != frozenPath {
		t.Fatal("caller changed frozen file topology")
	}
	if got, err := prepareSignedObserverPressurePilot(raw, wire, config, bundle, trust); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("unapproved role-path replacement was accepted")
	}
	row.tls.CA = bundle.files.reviewers[0].tls.Certificate
	if got, err := prepareSignedObserverPressurePilot(raw, wire, sha256.Sum256([]byte("observer config B")), bundle, trust); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("changed observer config was accepted")
	}
}

func TestSignedObserverPressurePublisherMayNotReuseCredentialRoles(t *testing.T) {
	raw, bundle, _, expiry := observerPressurePreparedBundleFixture(t)
	config := sha256.Sum256([]byte("isolated-config"))
	// Use the actual TLS client private key solely in this synthetic test
	// to sign an otherwise valid envelope and demonstrate the role collision.
	keyBytes, err := os.ReadFile(bundle.files.reviewers[0].tls.Key)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(keyBytes)
	if block == nil {
		t.Fatal("invalid synthetic TLS key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PrivateKey{"reviewer TLS client": parsed.(ed25519.PrivateKey)}
	for name, seed := range map[string]byte{
		"pressure SSH server": 11, "pressure SSH signer": 12,
		"enrollment signer": 240, "observer signer": 241,
		"Incus daemon": 16, "Incus client": 17,
	} {
		keys[name] = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	}
	for name, key := range keys {
		t.Run(name, func(t *testing.T) {
			wire, trust := signObserverPressureBundleFixture(t, bundle, config, key, expiry)
			if got, err := prepareSignedObserverPressurePilot(raw, wire, config, bundle, trust); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatal("existing credential supplied independent deployment authority")
			}
		})
	}
	// A separate envelope that approves this TLS peer pin cannot turn that
	// peer into both the expected endpoint identity and the publisher.
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{87}, ed25519.SeedSize))
	pin := observerPressureReviewerPin(key.Public().(ed25519.PublicKey))
	slot := observerPressureReservationSlot{id: "known-dashboard-local", role: pressureReservedDashboardTLSLocal}
	original := bundle.reservations
	bundle.reservations, err = assembleObserverPressureReservations(observerPressureReservationTopology{
		dashboardComplete: true, inventoryComplete: true, stockComplete: true,
		configured: []observerPressureReservationConfigured{{slot: slot}},
	}, []observerPressureReservationEvidence{{slot: slot, pin: pin}})
	if err != nil {
		t.Fatal(err)
	}
	reservationWire, reservationTrust := signObserverPressureBundleFixture(t, bundle, config, key, expiry)
	if got, err := prepareSignedObserverPressurePilot(raw, reservationWire, config, bundle, reservationTrust); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("reserved dashboard key was accepted as publisher")
	}
	bundle.reservations = original
	metadata, err := os.ReadFile(bundle.files.reviewerMetadata)
	if err != nil {
		t.Fatal(err)
	}
	var cfg observerPressureReviewerConfig
	if err := json.Unmarshal(metadata, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Hosts[0].Enrollment.ServerSPKI = observerPressureReviewerPin(key.Public().(ed25519.PublicKey))
	metadata, err = json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle.files.reviewerMetadata, metadata, 0600); err != nil {
		t.Fatal(err)
	}
	bundle.fileApproval.reviewerMetadata = sha256.Sum256(metadata)
	wire, trust := signObserverPressureBundleFixture(t, bundle, config, key, expiry)
	if got, err := prepareSignedObserverPressurePilot(raw, wire, config, bundle, trust); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("reviewer TLS peer was accepted as publisher")
	}
}

func TestSignedObserverPressureBundleRefusesNonUTF8InsteadOfSubstituting(t *testing.T) {
	_, bundle, _, _ := observerPressurePreparedBundleFixture(t)
	config := sha256.Sum256([]byte("isolated-config"))
	if _, _, err := freezeObserverPressureSignedBundle(bundle, config); err != nil {
		t.Fatal(err)
	}
	invalid := string([]byte{0xff})
	path := bundle.files.reviewerMetadata
	bundle.files.reviewerMetadata = path + invalid
	if frozen, _, err := freezeObserverPressureSignedBundle(bundle, config); frozen != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("non-UTF-8 path can collide with its Unicode replacement on signed wire")
	}
	bundle.files.reviewerMetadata = path
	slot := observerPressureReservationSlot{id: "inventory-signer", role: pressureReservedInventorySSHSigner}
	pin := observerPressureReviewerPin(observerPressureFixturePublicKey(53))
	var err error
	bundle.reservations, err = assembleObserverPressureReservations(observerPressureReservationTopology{
		dashboardComplete: true, inventoryComplete: true, stockComplete: true,
		configured: []observerPressureReservationConfigured{{slot: slot, alias: invalid}},
	}, []observerPressureReservationEvidence{{slot: slot, alias: invalid, pin: pin}})
	if err != nil {
		t.Fatal(err)
	}
	if frozen, _, err := freezeObserverPressureSignedBundle(bundle, config); frozen != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("non-UTF-8 alias can collide with its Unicode replacement on signed wire")
	}
}
