//go:build linux

package tier1writer

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// PlacementPressureReader fetches current proof using the writer's own
// independently pinned read-only observer credentials, before any DB lock.
type PlacementPressureReader func(context.Context, admission.StockProviderAuthority) *admission.Tier1PlacementPressure

// AttachPlacementPressure is called once before the installed listener starts.
func (s *Server) AttachPlacementPressure(read PlacementPressureReader) error {
	if s == nil || read == nil {
		return ErrConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.placementPressure != nil {
		return ErrConflict
	}
	s.placementPressure = read
	return nil
}

func (s *Server) readPlacementPressure(ctx context.Context, opID string, authority admission.StockProviderAuthority) []*admission.Tier1PlacementPressure {
	s.mu.Lock()
	read := s.placementPressure
	s.mu.Unlock()
	if read == nil {
		return nil
	}
	// Existing operations do not depend on observer availability. Keep the
	// gate configured with nil evidence in case the transaction finds a new
	// operation instead; only it can classify exact replay or recovery.
	if s.store.Tier1PressureOperationSeen(ctx, opID) {
		return []*admission.Tier1PlacementPressure{nil}
	}
	return []*admission.Tier1PlacementPressure{read(ctx, authority)}
}
