//go:build linux

package nativeapi

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
)

// VerifyDisposableOwnerRuntime is a read-only building block and does not
// attach an execution boundary or authorize a native operation. Client/owner
// identity is rechecked against the exact retained runtime and fresh endpoint,
// not inferred from a capsule's previously consumed ClaimClient bit.
func (c *Client) VerifyDisposableOwnerRuntime(ctx context.Context, running *nativecapsule.Running, enrolled nativeegress.Birth) error {
	if ctx == nil || ctx.Err() != nil || c == nil || running == nil || c.capsule != running ||
		c.domain != nil || c.http == nil || c.http.Transport != running || !c.ownerClaimed.Load() ||
		!c.policy.Protected() || !c.identity.Valid() || c.identity.DomainID() != running.BirthID() ||
		c.policy.DomainID() != running.BirthID() || c.policy.spec.EgressDigest != enrolled.Policy().Digest() ||
		c.policy.spec.NativeSHA256 != running.NativeSHA256() || c.policy.spec.LauncherSHA256 != running.LauncherSHA256() ||
		running.CheckOwnerPreviewEgress(ctx, enrolled) != nil {
		return ErrNative
	}
	// Identity is a new fixed read of the actual pinned peer; its method
	// refuses a changed daemon identity. Scope is rechecked by transport.
	if fresh, err := c.Identity(ctx); err != nil || !fresh.Valid() || ctx.Err() != nil {
		return ErrNative
	}
	if _, err := running.StorageBudgets(ctx); err != nil || ctx.Err() != nil {
		return ErrNative
	}
	return nil
}
