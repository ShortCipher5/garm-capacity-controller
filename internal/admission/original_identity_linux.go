package admission

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

// ReobserveOriginalIncarnation is a bounded, read-only restart diagnostic.
// Always loads the ORIGINAL creation through the validated immutable journal;
// neither the provider's name nor a caller-supplied observation is accepted.
// A missing original/GET/identity mismatch is unknown, never "already deleted".
// No transaction spans network I/O. No path here can delete or return a slot.
func (s *SQLiteStore) ReobserveOriginalIncarnation(ctx context.Context, key string, backend *incusapi.Client) (incusapi.InstanceIdentityObservation, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	entry, err := s.LookupCreateEvidence(ctx, key)
	if err != nil {
		return incusapi.InstanceIdentityObservation{}, err
	}
	return backend.ReobserveOriginalIdentity(ctx, entry.Observation.Identity)
}
