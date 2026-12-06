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
	return NewAdvisoryReaderWithPressureSource(store, source, false, func(ctx context.Context) (pressurehold.Snapshot, error) {
		return holds.AdvisorySnapshot(ctx, checkpoint)
	})
}

// NewAdvisoryReaderWithPressureSource installs a separately authenticated
// placement advisory source. It never mounts the active grant or lifecycle path.
func NewAdvisoryReaderWithPressureSource(store *admission.SQLiteStore, source *garmapi.DemandClient, proposal bool, read func(context.Context) (pressurehold.Snapshot, error)) (*AdvisoryReader, error) {
	if read == nil {
		return nil, capacitybroker.ErrSnapshot
	}
	r, err := newAdvisoryReader(store, source, false)
	if err != nil {
		return nil, err
	}
	r.reader.allocatorProposal = proposal
	r.reader.pressureHold = &advisoryHoldSource{read}
	return r, nil
}

type advisoryHoldSource struct {
	read func(context.Context) (pressurehold.Snapshot, error)
}

func (s *advisoryHoldSource) CurrentAdvisoryPressureRevision(ctx context.Context) (advisoryPressureRevision, error) {
	if s == nil || s.read == nil {
		return advisoryPressureRevision{}, capacitybroker.ErrSnapshot
	}
	snapshot, err := s.read(ctx)
	return advisoryPressureRevision(snapshot.Token), err
}

func (s *advisoryHoldSource) veto(ctx context.Context, stock capacitybroker.Snapshot, blocked map[string]bool) (advisoryPressureRevision, error) {
	if s == nil || s.read == nil {
		return advisoryPressureRevision{}, capacitybroker.ErrSnapshot
	}
	v, err := s.read(ctx)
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
