//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func TestSignedObserverLaunchUsesExactNormallyDecodedConfigSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observer.json")
	if launch, err := preflightSignedObserverPressureLaunch(path, nil); launch != nil || err != nil {
		t.Fatal("omitted pressure option read an absent config")
	}
	raw, bundle, withdraw, expiry := observerPressurePreparedBundleFixture(t)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{87}, ed25519.SeedSize))
	config := []byte(`{"listen":"127.0.0.1:43729","stock":{"providers":["fixture"]}}`)
	wire, trust := signObserverPressureBundleFixture(t, bundle, sha256.Sum256(config), key, expiry)
	input := &observerSignedPressureLaunchInput{manifest: raw, envelope: wire, bundle: bundle, trust: trust}
	if launch, err := preflightSignedObserverPressureLaunch(path, input); launch != nil || err == nil {
		t.Fatal("explicit request with missing config silently fell back")
	}
	write := func(body []byte) {
		t.Helper()
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(config)
	launch, err := preflightSignedObserverPressureLaunch(path, input)
	if err != nil || launch == nil || !launch.pressure.live() ||
		launch.config.Listen != "127.0.0.1:43729" || len(launch.config.Stock.Providers) != 1 ||
		launch.config.Stock.Providers[0] != "fixture" {
		t.Fatalf("approved snapshot did not decode to the dormant launch: %v", err)
	}
	// Same JSON value; different exact raw bytes. Neither a remarshal nor a
	// second read is allowed to stand in for the bytes interpreted above.
	write(append(bytes.Clone(config), '\n'))
	parsed, _, err := readObserverDashboardConfigSnapshot(path)
	if err != nil || parsed.Listen != launch.config.Listen {
		t.Fatal("fixture changed the ordinary parsed value")
	}
	if got, err := preflightSignedObserverPressureLaunch(path, input); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("unapproved byte replacement passed signed launch preflight")
	}
	if launch.config.Listen != "127.0.0.1:43729" || launch.config.Stock.Providers[0] != "fixture" {
		t.Fatal("path replacement changed previously decoded configuration")
	}
	write(config)
	withdraw()
	if launch.pressure.live() {
		t.Fatal("prepared pressure authority survived withdrawal")
	}
	if got, err := preflightSignedObserverPressureLaunch(path, input); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("withdrawn authorization silently fell back")
	}
}

func TestSignedObserverLaunchRefusesConfigAuthorizationAndExpiredEnvelope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observer.json")
	raw, bundle, _, expiry := observerPressurePreparedBundleFixture(t)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{87}, ed25519.SeedSize))
	for _, test := range []struct {
		name   string
		config []byte
		expiry time.Time
	}{
		{"in-band authority", []byte(`{"listen":"127.0.0.1:43729","authority":{"approved":true}}`), expiry},
		{"expired", []byte(`{"listen":"127.0.0.1:43729"}`), time.Now().Add(-time.Second)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(path, test.config, 0600); err != nil {
				t.Fatal(err)
			}
			wire, trust := signObserverPressureBundleFixture(t, bundle, sha256.Sum256(test.config), key, test.expiry)
			input := &observerSignedPressureLaunchInput{manifest: raw, envelope: wire, bundle: bundle, trust: trust}
			if launch, err := preflightSignedObserverPressureLaunch(path, input); launch != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatal("invalid explicit pilot configuration was accepted")
			}
		})
	}
}
