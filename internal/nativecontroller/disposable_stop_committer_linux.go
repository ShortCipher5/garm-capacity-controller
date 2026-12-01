//go:build linux

package nativecontroller

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// DisposableStopCommitter can witness and commit receipts for a STOP the
// original owner already issued. It cannot issue STOP, DELETE or release.
type DisposableStopCommitter struct {
	coordinator *Coordinator
}

// NewDisposableStopCommitter binds the existing pinned coordinator to the
// exact disposable ledger. This is an in-process helper, not a route, command,
// service option, or runtime authority.
func (c *Coordinator) NewDisposableStopCommitter(store *admission.SQLiteStore) (DisposableStopCommitter, error) {
	if c == nil || store == nil || c.store != store {
		return DisposableStopCommitter{}, ErrConfiguration
	}
	if store.RuntimeLineageBound() {
		return DisposableStopCommitter{}, ErrUnqualified
	}
	if c.binding.Sequence <= 0 || c.binding.Spec.DomainID != c.owner.DomainID ||
		c.binding.Spec.PolicyDigest != c.policy.Digest() || c.binding.Spec.OwnerServerLeaf != c.owner.OwnerServerLeaf ||
		c.timeout <= 0 || c.poll <= 0 {
		return DisposableStopCommitter{}, ErrConfiguration
	}
	return DisposableStopCommitter{coordinator: c}, nil
}

// BoundTo checks identity rather than path: a copied/reopened ledger must not
// substitute for the participant that owns the original registration.
func (d DisposableStopCommitter) BoundTo(store *admission.SQLiteStore) bool {
	return d.coordinator != nil && store != nil && d.coordinator.store == store && !store.RuntimeLineageBound()
}

func (d DisposableStopCommitter) Commit(ctx context.Context, store *admission.SQLiteStore, permit, claim string) error {
	if !d.BoundTo(store) {
		return ErrUnqualified
	}
	_, err := d.coordinator.commitObservedPreviewStop(ctx, permit, claim)
	return err
}
