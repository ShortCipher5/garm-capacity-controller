//go:build linux

package nativecontrol

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// recordOriginalTerminalWitness is a private diagnostic ingress to the
// guarded journal. It opens no native socket and depends on independent
// authenticated original-owner observations already read by the controller.
// Success does not settle the operation or change the guarded writer state.
func (g *nativeCreateDispatch) recordOriginalTerminalWitness(ctx context.Context, store *admission.SQLiteStore, claimID string, original nativeidentity.Observation, accepted, terminal nativeidentity.OperationObservation) error {
	if g == nil || g.journal == nil || g.checkpoint == nil || store == nil || ctx == nil || ctx.Err() != nil {
		return ErrControl
	}
	file, err := g.checkpoint.readNativeCreateCheckpoint(claimID)
	if err != nil {
		return ErrControl
	}
	witness, err := store.ObserveNativeCreateTerminalWitness(ctx, claimID, file.RequestDigest, file.OwnerLeaf, file.Record, original, accepted, terminal)
	if err != nil || g.journal.RecordTerminalWitness(ctx, witness) != nil {
		return ErrControl
	}
	return nil
}
