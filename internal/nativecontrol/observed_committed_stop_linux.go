//go:build linux

package nativecontrol

import (
	"context"
	"crypto/tls"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// bindObservedStopConfirmation is for an in-process disposable harness only.
// The supplied state must come from the actual authenticated owner connection.
// This binds no route or runtime authority and never submits a STOP.
func bindObservedStopConfirmation(store *admission.SQLiteStore, ownerState *tls.ConnectionState) observedStopConfirmation {
	return func(ctx context.Context, key observedStopKey) (committedObservedStop, bool, error) {
		proof, ready, err := store.ReadNeutralStopProof(ctx, ownerState, key.permit, key.claim)
		if err != nil || !ready {
			return committedObservedStop{}, false, err
		}
		env, parent, receipt, seq, ok := proof.Facts()
		r := receipt.Record
		if !ok || r.Step != admission.NativeRetireStop || r.Outcome != "succeeded" {
			return committedObservedStop{}, false, errObservedLifecycle
		}
		return committedObservedStop{
			key: observedStopKey{r.PermitID, env, parent, r.ClaimID, r.IntentDigest, r.OperationID,
				r.DomainID, r.PolicyDigest, r.ResourceID, r.NativeName},
			sequence: seq,
		}, true, nil
	}
}
