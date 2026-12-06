//go:build linux

package main

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressureadviceclient"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type writerPressureAdmissionConfig = pressureadviceclient.Config

func installWriterPressureAdmission(s *tier1writer.Server, cfg writerPressureAdmissionConfig) (func(), error) {
	read, closeReader, err := pressureadviceclient.Open(cfg)
	if err != nil {
		return nil, err
	}
	if err := s.AttachPlacementPressure(func(ctx context.Context, authority admission.StockProviderAuthority) *admission.Tier1PlacementPressure {
		started := time.Now().UTC()
		window, err := admission.CaptureTier1PressureWindow()
		if err != nil {
			return nil
		}
		advice, err := read(ctx)
		if err != nil || ctx.Err() != nil {
			return nil
		}
		window, err = window.MarkReceipt()
		if err != nil {
			return nil
		}
		return writerPlacementProof(cfg, advice, authority.PoolID, started, time.Now().UTC(), window)
	}); err != nil {
		closeReader()
		return nil, err
	}
	return closeReader, nil
}

func writerPlacementProof(cfg writerPressureAdmissionConfig, advice observerview.PressureAdvice, pool string, started, received time.Time, window admission.Tier1PressureWindow) *admission.Tier1PlacementPressure {
	state, placement := advice.State, advice.Placement
	deadline := started.Add(5 * time.Second)
	if !window.Current() || received.Before(started) || !received.Before(deadline) || advice.Host != cfg.Host || advice.Epoch != cfg.Epoch ||
		advice.Roster != cfg.Roster || !state.Available || state.Revision < 0 || state.Revision > 4095 ||
		state.Held != (state.Revision%2 == 1) || !isHex32(placement.WriterLineage) || placement.WriterGeneration == 0 ||
		placement.DomainBinding <= 0 || len(placement.PoolRevisions) == 0 || len(placement.PoolRevisions) > 128 || placement.PoolRevisions[pool] <= 0 {
		return nil
	}
	if !state.Held {
		if state.Status != "not_blocked_by_pressure" || state.Observed.IsZero() || state.Observed.After(received) ||
			!received.Before(state.Observed.Add(30*time.Second)) {
			return nil
		}
		deadline = minTime(deadline, state.Observed.Add(30*time.Second))
	}
	window, err := window.LimitRemaining(deadline.Sub(received))
	if err != nil {
		return nil
	}
	return &admission.Tier1PlacementPressure{
		Lineage: placement.WriterLineage, Host: advice.Host, Generation: placement.WriterGeneration,
		DomainBinding: placement.DomainBinding, PoolRevision: placement.PoolRevisions[pool], Observed: state.Observed,
		Issued: received, Expires: deadline, Held: state.Held, Window: window,
	}
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
