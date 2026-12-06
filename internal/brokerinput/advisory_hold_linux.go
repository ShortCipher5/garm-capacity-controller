package brokerinput

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurehold"
)

// NewAdvisoryReaderWithPressureHolds adds a read-only new-placement veto only.
// A caller must qualify independent checkpoint storage before constructing it.
// Alternate stock previews are intentionally not enabled by this constructor;
// those previews use distinct models and must separately implement the veto.
func NewAdvisoryReaderWithPressureHolds(store *admission.SQLiteStore, source *garmapi.DemandClient, holds *pressurehold.Store, checkpoint *pressurehold.CheckpointRepository) (*AdvisoryReader, error) {
	if holds == nil || checkpoint == nil {
		return nil, capacitybroker.ErrSnapshot
	}
	r, err := newAdvisoryReader(store, source, false)
	if err != nil {
		return nil, err
	}
	r.reader.pressureHold = &advisoryHoldSource{holds, checkpoint}
	return r, nil
}

type advisoryHoldSource struct {
	holds      *pressurehold.Store
	checkpoint *pressurehold.CheckpointRepository
}

func (s *advisoryHoldSource) CurrentAdvisoryPressureRevision(ctx context.Context) (advisoryPressureRevision, error) {
	token, err := s.holds.AdvisoryCheckpoint(ctx, s.checkpoint)
	return advisoryPressureRevision(token), err
}

func (s *advisoryHoldSource) veto(ctx context.Context, stock capacitybroker.Snapshot, blocked map[string]bool) (advisoryPressureRevision, error) {
	v, err := s.holds.AdvisorySnapshot(ctx, s.checkpoint)
	if err != nil {
		return advisoryPressureRevision{}, err
	}
	return applyAdvisoryHoldVeto(stock, blocked, v)
}

func applyAdvisoryHoldVeto(stock capacitybroker.Snapshot, blocked map[string]bool, verified pressurehold.Snapshot) (advisoryPressureRevision, error) {
	if verified.Token == ([32]byte{}) || len(verified.Hosts) == 0 || blocked == nil {
		return advisoryPressureRevision{}, capacitybroker.ErrSnapshot
	}
	// A roster is the exact opted-in subset, not the whole fleet. Unknown
	// scheduler keys withhold the plan rather than silently dropping a hold.
	for _, row := range verified.Hosts {
		if _, ok := stock.Hosts[row.Host]; !ok {
			return advisoryPressureRevision{}, capacitybroker.ErrSnapshot
		}
	}
	for _, row := range verified.Hosts {
		if row.Held {
			blocked[row.Host] = true
		}
	}
	return advisoryPressureRevision(verified.Token), nil
}
