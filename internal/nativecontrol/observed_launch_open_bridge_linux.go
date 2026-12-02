//go:build linux

package nativecontrol

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// openOriginalObservedPreview keeps readback, durable enrollment, and the
// first held-cgroup read in one bounded local sequence. Discovery, polling,
// completion and all retirement mutations are deliberately absent here.
func (o *executionOwner) openOriginalObservedPreview(ctx context.Context, store *admission.SQLiteStore, ownerTLS *tls.ConnectionState, permit string, registration admission.NativeCounterRegistration, sink func(context.Context, neutralSealedMeasurement) error) (*observedOwnerLifecycle, error) {
	if o == nil || store == nil || store.RuntimeLineageBound() || ctx == nil || ctx.Err() != nil || ownerTLS == nil || !permitID(permit) || sink == nil {
		return nil, errObservedLifecycle
	}
	stage, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	proof, err := o.observeOriginalProtectedLaunch(stage, permit)
	if err != nil {
		return nil, errObservedLifecycle
	}
	launch, err := store.RecordNeutralLaunchPreview(stage, ownerTLS, permit, registration, proof)
	if err != nil {
		return nil, errObservedLifecycle
	}
	// openObservedLifecycle detaches the successfully opened sampler to its
	// own bounded lifetime. cancel only invalidates the short launch proof.
	return o.openObservedLifecycle(stage, permit, launch, bindObservedStopConfirmation(store, ownerTLS), sink)
}
