package sshinventory

import (
	"context"

	"golang.org/x/crypto/ssh"
)

// RetainedInventoryIdentity separates the expected configured host key from
// the actual local retained signer. It is not remote observation evidence.
type RetainedInventoryIdentity struct {
	ExpectedHostSPKISHA256 string
	LocalSignerSPKISHA256  string
}

// NewRetainedInventoryClient keeps one already-read local signer in the
// existing exact-key, fixed-command transport. It neither loads a credential
// nor dials or changes the existing runtime timeout and command restrictions.
func NewRetainedInventoryClient(c Config, signer ssh.Signer) (*Client, RetainedInventoryIdentity, error) {
	if signer == nil {
		return nil, RetainedInventoryIdentity{}, ErrInventory
	}
	resolve := func(ctx context.Context, alias string) (ssh.Signer, error) {
		if ctx == nil || ctx.Err() != nil || alias != c.CredentialRef {
			return nil, ErrInventory
		}
		return signer, nil
	}
	pinned, err := New(c, resolve)
	if err != nil {
		return nil, RetainedInventoryIdentity{}, ErrInventory
	}
	pins := RolePins{ServerSPKISHA256: observedRolePin(pinned.hostKey), ClientSPKISHA256: observedRolePin(signer.PublicKey())}
	client, err := NewRolePinnedClient(c, resolve, pins)
	if err != nil {
		return nil, RetainedInventoryIdentity{}, ErrInventory
	}
	return client, RetainedInventoryIdentity{ExpectedHostSPKISHA256: pins.ServerSPKISHA256, LocalSignerSPKISHA256: pins.ClientSPKISHA256}, nil
}
