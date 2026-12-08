package sshinventory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestRetainedInventorySignerResolvesOnlyItsFrozenRole(t *testing.T) {
	key := func(seed byte) ssh.Signer {
		t.Helper()
		signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)))
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	local, peer := key(16), key(17)
	c := Config{Address: "192.0.2.10", Port: 22, User: "garm-inventory", CredentialRef: "inventory",
		HostKey: string(ssh.MarshalAuthorizedKey(peer.PublicKey()))}
	client, identity, err := NewRetainedInventoryClient(c, local)
	if err != nil || identity.LocalSignerSPKISHA256 != observedRolePin(local.PublicKey()) ||
		identity.ExpectedHostSPKISHA256 != observedRolePin(peer.PublicKey()) {
		t.Fatalf("local retained signer or configured peer not pinned: %v", err)
	}
	signer, err := client.resolve(t.Context(), c.CredentialRef)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("synthetic SSH role proof")
	sig, err := signer.Sign(rand.Reader, payload)
	if err != nil || local.PublicKey().Verify(payload, sig) != nil {
		t.Fatal("ordinary client resolver did not use the retained signer")
	}
	if _, err := client.resolve(t.Context(), "another"); !errors.Is(err, ErrInventory) {
		t.Fatal("retained resolver accepted another alias")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.resolve(ctx, c.CredentialRef); !errors.Is(err, ErrInventory) {
		t.Fatal("retained resolver accepted cancelled work")
	}
	if got, _, err := NewRetainedInventoryClient(c, peer); got != nil || !errors.Is(err, ErrInventory) {
		t.Fatal("same key was accepted for signer and peer")
	}
}
