//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func TestPressureStartupFromDormantDoesNotSkipIdentityBinding(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observer.json")
	body := []byte(`{"listen":"127.0.0.1:43729"}`)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	raw, bundle, withdraw, expiry := observerPressurePreparedBundleFixture(t)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{87}, ed25519.SeedSize))
	wire, trust := signObserverPressureBundleFixture(t, bundle, sha256.Sum256(body), key, expiry)
	base, err := preflightSignedObserverPressureLaunch(path, &observerSignedPressureLaunchInput{
		manifest: raw, envelope: wire, bundle: bundle, trust: trust,
	})
	if err != nil || base == nil {
		t.Fatalf("prepare signed config: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// No ordinary TLS was configured: signed pressure preparation alone
	// must not provide the ability to bind or start the observer.
	if got, err := prepareSignedObserverPressureStartupFromDormant(context.Background(), base); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("missing ordinary credentials passed startup")
	}
	withdraw()
	if got, err := prepareSignedObserverPressureStartupFromDormant(context.Background(), base); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("withdrawn pressure configuration passed startup")
	}
}
