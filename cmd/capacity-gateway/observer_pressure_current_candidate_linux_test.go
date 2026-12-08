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

func TestCurrentObserverPressureCandidateRetainsConfigAcrossArtifactLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observer.json")
	raw, bundle, withdraw, expiry := observerPressurePreparedBundleFixture(t)
	body := []byte(`{"listen":"127.0.0.1:43729"}`)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{87}, ed25519.SeedSize))
	calls := 0
	load := func(received *observerPressurePilotApprovalBundle, digest [32]byte) (*observerSignedPressureLaunchInput, error) {
		calls++
		if received != bundle || digest != sha256.Sum256(body) {
			t.Fatal("artifact reader did not receive the protected bytes' digest")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		wire, trust := signObserverPressureBundleFixture(t, bundle, digest, key, expiry)
		return &observerSignedPressureLaunchInput{manifest: raw, envelope: wire, bundle: bundle, trust: trust}, nil
	}
	launch, err := prepareCurrentObserverPressureCandidate(path, bundle, load)
	if err != nil || launch == nil || launch.config.Listen != "127.0.0.1:43729" || calls != 1 {
		t.Fatalf("retained config did not survive artifact load: %v", err)
	}
	withdraw()
	if got, err := prepareCurrentObserverPressureCandidate(path, bundle, load); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) || calls != 1 {
		t.Fatal("withdrawn authority reached file loading")
	}
}

func TestCurrentObserverPressureCandidateRejectsAlternatePolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observer.json")
	if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:43729"}`), 0600); err != nil {
		t.Fatal(err)
	}
	_, bundle, _, _ := observerPressurePreparedBundleFixture(t)
	load := func(*observerPressurePilotApprovalBundle, [32]byte) (*observerSignedPressureLaunchInput, error) {
		return &observerSignedPressureLaunchInput{bundle: bundle, historyRetention: time.Minute}, nil
	}
	if launch, err := prepareCurrentObserverPressureCandidate(path, bundle, load); launch != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("alternate policy did not fail closed")
	}
}
