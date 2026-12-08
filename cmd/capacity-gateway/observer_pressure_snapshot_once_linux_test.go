//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestObserverPressurePreflightUsesRetainedSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observer.json")
	body := []byte(`{"listen":"127.0.0.1:43729","stock":{"providers":["fixture"]}}`)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := readSignedObserverConfig(path)
	if err != nil || snapshot == nil || snapshot.digest != sha256.Sum256(body) {
		t.Fatalf("prepare snapshot: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	raw, bundle, withdraw, expiry := observerPressurePreparedBundleFixture(t)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{87}, ed25519.SeedSize))
	wire, trust := signObserverPressureBundleFixture(t, bundle, snapshot.digest, key, expiry)
	input := &observerSignedPressureLaunchInput{manifest: raw, envelope: wire, bundle: bundle, trust: trust}
	launch, err := preflightSignedObserverPressureSnapshot(snapshot, input)
	if err != nil || launch == nil || launch.config.Listen != "127.0.0.1:43729" {
		t.Fatalf("consuming a prepared snapshot must not reopen the path: %v", err)
	}
	withdraw()
	if got, err := preflightSignedObserverPressureSnapshot(snapshot, input); got != nil || err == nil {
		t.Fatal("snapshot bypassed withdrawal")
	}
}
