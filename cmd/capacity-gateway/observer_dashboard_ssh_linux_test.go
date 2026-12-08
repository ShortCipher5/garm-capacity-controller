//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
	"golang.org/x/crypto/ssh"
)

func observerDashboardSSHStageFixture(t *testing.T) (observerDashboardConfig, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "inventory-key")
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{34}, ed25519.SeedSize))
	raw, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600); err != nil {
		t.Fatal(err)
	}
	target := func(address string, seed byte) sshinventory.Config {
		t.Helper()
		peer, err := ssh.NewPublicKey(observerPressureFixturePublicKey(seed))
		if err != nil {
			t.Fatal(err)
		}
		return sshinventory.Config{Address: address, Port: 22, User: "garm-inventory",
			CredentialRef: "whole-host", HostKey: string(ssh.MarshalAuthorizedKey(peer))}
	}
	return observerDashboardConfig{
		WholeHosts: map[string]sshinventory.Config{
			"one": target("192.0.2.10", 35), "two": target("192.0.2.11", 36),
		},
		WholeHostKeyFiles: map[string]string{"whole-host": path},
	}, path
}

func TestObserverDashboardSSHStageBindsLocalEvidenceAndRetainsPreparedClients(t *testing.T) {
	c, path := observerDashboardSSHStageFixture(t)
	resolve := sshinventory.PrivateKeyFiles(c.WholeHostKeyFiles)
	calls := 0
	s, err := prepareObserverDashboardSSHWithResolver(t.Context(), c, func(ctx context.Context, ref string) (ssh.Signer, error) {
		calls++
		return resolve(ctx, ref)
	})
	if err != nil || calls != 1 || !s.matches(c) {
		t.Fatalf("shared configured signer did not load exactly once: %v", err)
	}
	localPin := observerPressureReviewerPin(observerPressureFixturePublicKey(34))
	r := s.identities()
	if len(r) != 2 || r[0].host != "one" || r[0].localSigner.alias != "whole-host" ||
		r[0].localSigner.slot.role != pressureReservedInventorySSHSigner ||
		r[0].localSigner.slot.id != "inventory-signer-one" || r[0].localSigner.pin != localPin ||
		r[0].peerSlot.role != pressureReservedInventorySSHPeer ||
		r[0].expectedPeerPin != observerPressureReviewerPin(observerPressureFixturePublicKey(35)) ||
		r[1].expectedPeerPin != observerPressureReviewerPin(observerPressureFixturePublicKey(36)) || r[1].localSigner.pin != localPin {
		t.Fatal("configured peer expectations or actual local signer identity not bound to their roles")
	}
	r[0].localSigner.pin = "changed"
	if s.identities()[0].localSigner.pin != localPin {
		t.Fatal("returned roster was not detached")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	sources, err := buildObserverHeadroomSources(c, s)
	if err != nil || sources["one"] != s.clients["one"] || sources["two"] != s.clients["two"] || calls != 1 {
		t.Fatalf("ordinary constructors did not use retained clients: %v", err)
	}
	target := c.WholeHosts["one"]
	target.Address = "192.0.2.12"
	c.WholeHosts["one"] = target
	if sources, err := buildObserverHeadroomSources(c, s); sources != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("prepared clients silently rebound to a changed endpoint")
	}
}

func TestObserverDashboardSSHStageEndsOnUnprovenAliasAndDoesNotChangeDefault(t *testing.T) {
	c, path := observerDashboardSSHStageFixture(t)
	c.WholeHostKeyFiles["unused"] = path + ".missing"
	if s, err := prepareObserverDashboardSSHWithResolver(t.Context(), c, func(context.Context, string) (ssh.Signer, error) {
		t.Fatal("unproven alias reached credential loader")
		return nil, nil
	}); s != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("an unused credential alias was silently counted as evidence")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if sources, err := buildObserverHeadroomSources(c, nil); err != nil || len(sources) != 2 {
		t.Fatalf("legacy lazy resolver was unexpectedly read or tightened: %v", err)
	}
	delete(c.WholeHostKeyFiles, "unused")
	if s, err := prepareObserverDashboardSSH(t.Context(), c); s != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("prepared mode accepted an unreadable active credential")
	}
}
