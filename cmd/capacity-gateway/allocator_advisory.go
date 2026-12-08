package main

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"time"
)

// This configuration is independent of allocator_loop: no lifecycle transition
// or grant writer is reachable through this reader.
type allocatorAdvisoryConfiguration struct {
	Pressure            *allocatorPressureAdvisoryConfig `json:"tier3_pressure,omitempty"`
	RepositoryIDs       []string                         `json:"repository_ids"`
	StockIdlePreview    bool                             `json:"stock_idle_preview,omitempty"`
	StockMaximumPreview bool                             `json:"stock_maximum_preview,omitempty"`
	// AllocatorProposal attaches the observe-only cross-repository allocation
	// proposal to each cached read. It stays read-only: it never enables the
	// allocator_loop writer path or any GARM write.
	AllocatorProposal bool `json:"allocator_proposal,omitempty"`
	IntervalSeconds   int  `json:"interval_seconds"`
}

func configuredAllocatorAdvisory(ctx context.Context, c configuration, store *admission.SQLiteStore) (*brokerinput.AdvisoryLoop, func(), error) {
	noop := func() {}
	if c.AllocatorAdvisory == nil {
		return nil, noop, nil
	}
	source, err := allocatorAdvisorySource(c)
	if err != nil {
		return nil, noop, err
	}
	var reader *brokerinput.AdvisoryReader
	closePressure := noop
	switch {
	case c.AllocatorAdvisory.Pressure != nil:
		var e error
		read, cleanup, e := buildAllocatorPressureAdvisory(*c.AllocatorAdvisory.Pressure)
		if e != nil {
			source.Close()
			return nil, noop, e
		}
		closePressure = cleanup
		reader, err = brokerinput.NewAdvisoryReaderWithPressureSource(store, source, c.AllocatorAdvisory.AllocatorProposal, read)
	case c.AllocatorAdvisory.AllocatorProposal:
		reader, err = brokerinput.NewAdvisoryReaderWithAllocatorProposal(store, source, c.AllocatorAdvisory.StockMaximumPreview, c.AllocatorAdvisory.StockIdlePreview)
	default:
		reader, err = brokerinput.NewAdvisoryReaderWithStockPreviews(store, source, c.AllocatorAdvisory.StockMaximumPreview, c.AllocatorAdvisory.StockIdlePreview)
	}
	if err != nil {
		closePressure()
		source.Close()
		return nil, noop, err
	}
	loop, err := brokerinput.StartAdvisoryLoop(ctx, reader, time.Duration(c.AllocatorAdvisory.IntervalSeconds)*time.Second)
	if err != nil {
		closePressure()
		source.Close()
		return nil, noop, err
	}
	return loop, func() { loop.Close(); closePressure(); source.Close() }, nil
}

// Local-only constructor: does not Observe, poll, open ledger, or grant authority.
func allocatorAdvisorySource(c configuration) (*garmapi.DemandClient, error) {
	if c.AllocatorAdvisory == nil {
		return nil, nil
	}
	if (c.AllocatorAdvisory.Pressure != nil) != c.EnableTier3PressureAdvisory ||
		c.EnableTier3PressureAdvisory && (c.AllocatorAdvisory.StockIdlePreview || c.AllocatorAdvisory.StockMaximumPreview) {
		return nil, brokerinput.ErrRuntimeAuthority
	}
	// At 60 seconds the previous one-minute sample always expires before
	// the next poll. Leave the usual advisory interval unchanged when off.
	intervalLimit := 60
	if c.AllocatorAdvisory.StockMaximumPreview || c.AllocatorAdvisory.StockIdlePreview {
		intervalLimit = 45
	}
	if c.AllocatorAdvisory.IntervalSeconds < 15 || c.AllocatorAdvisory.IntervalSeconds > intervalLimit || c.Admin == nil || len(c.AllocatorAdvisory.RepositoryIDs) == 0 || !c.Garm.ManagedProxy || c.Garm.TokenFile != "" {
		return nil, brokerinput.ErrRuntimeAuthority
	}
	if c.AllocatorAdvisory.StockIdlePreview && len(c.AllocatorAdvisory.RepositoryIDs) > 8 {
		return nil, brokerinput.ErrRuntimeAuthority
	}
	trust, err := securefiles.LoadTLS(c.Garm.TLS)
	if err != nil {
		return nil, err
	}
	source, err := garmapi.NewManagedDemand(c.Garm.Endpoint, c.Garm.ProxyServerKeyPin, c.Controller, trust, c.Garm.Providers, c.AllocatorAdvisory.RepositoryIDs)
	if err != nil {
		return nil, err
	}
	return source, nil
}
