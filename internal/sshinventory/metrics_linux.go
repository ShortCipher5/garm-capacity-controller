package sshinventory

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/ed25519key"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"golang.org/x/crypto/ssh"
)

func (c *Client) ReadSignedMetrics(ctx context.Context, pinned ed25519.PublicKey) (hostinventory.OSMetrics, error) {
	if !ed25519key.ValidPublicKey(pinned) {
		return hostinventory.OSMetrics{}, ErrInventory
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return hostinventory.OSMetrics{}, ErrInventory
	}
	challenge := hex.EncodeToString(nonce[:])
	started := time.Now().UTC()
	var roles RolePins
	raw, err := c.runFixedObserved(ctx, hostinventory.SignedMetricsCommand, challenge+"\n", &roles)
	if err != nil {
		return hostinventory.OSMetrics{}, err
	}
	signer, err := ssh.NewPublicKey(pinned)
	if err != nil {
		return hostinventory.OSMetrics{}, ErrInventory
	}
	signerPin := observedRolePin(signer)
	if signerPin == "" || signerPin == roles.ClientSPKISHA256 || signerPin == roles.ServerSPKISHA256 {
		return hostinventory.OSMetrics{}, ErrInventory
	}
	return hostinventory.VerifySignedMetrics(raw, challenge, pinned, started, time.Now().UTC())
}
