//go:build linux

package jobobserver

import (
	"context"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

var (
	errBoundWriterUnknown = errors.New("job observer writer authority is unverified")
	// ErrBoundWriterWithdrawn means a successful inspection fenced this writer.
	ErrBoundWriterWithdrawn = errors.New("job observer writer authority was withdrawn or replaced")
)

type writerAuthorityLookup func(context.Context) (admission.Tier1ActivationRecord, admission.Tier1WriterAuthorityState, error)

func boundWriterProbe(lookup writerAuthorityLookup, generation uint64, authorityID string) func(context.Context) error {
	return func(ctx context.Context) error {
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		_, current, err := lookup(probe)
		if probe.Err() != nil {
			return errBoundWriterUnknown
		}
		// The lookup returns WriterAuthority only after validating the row
		// and finding an authority ID other than the store's bound ID.
		if errors.Is(err, admission.ErrTier1WriterAuthority) {
			return ErrBoundWriterWithdrawn
		}
		// NotActivated also wraps ambiguous query and scan failures. Never
		// treat a failed read as positive withdrawal or allow it to ingest.
		if err != nil {
			return errBoundWriterUnknown
		}
		if current.Status != "active" || current.Generation != generation || current.AuthorityID != authorityID {
			return ErrBoundWriterWithdrawn
		}
		return nil
	}
}

// CheckBoundTier1 verifies the same pinned authority used by StartBoundTier1.
// The caller must pause on any error; ErrBoundWriterWithdrawn is terminal.
func (s *Service) CheckBoundTier1(ctx context.Context, authorityID string) error {
	if s == nil || s.store == nil || ctx == nil || s.writerGeneration == 0 || authorityID == "" {
		return ErrConfiguration
	}
	return boundWriterProbe(s.store.LookupTier1Activation, s.writerGeneration, authorityID)(ctx)
}

// StartBoundTier1 starts exactly one core writer-owned lifecycle poller.
// Boot requires positive authority; runtime uncertainty pauses new cycles and
// settlement until the same pinned writer is proved again.
func (s *Service) StartBoundTier1(parent context.Context, authorityID string) (func(), error) {
	noop := func() {}
	if s == nil || s.store == nil || parent == nil || parent.Err() != nil || s.writerGeneration == 0 || authorityID == "" {
		return noop, ErrConfiguration
	}
	check := func(ctx context.Context) error { return s.CheckBoundTier1(ctx, authorityID) }
	if check(parent) != nil {
		return noop, ErrConfiguration
	}
	life, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runBoundWriter(life, s.interval, func(ctx context.Context) error {
			_, err := s.cycle(ctx, check)
			return err
		}, waitBoundWriter)
	}()
	return func() { cancel(); <-done }, nil
}

func waitBoundWriter(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

func runBoundWriter(ctx context.Context, interval time.Duration, cycle func(context.Context) error, wait func(context.Context, time.Duration) bool) {
	retry := time.Second
	for ctx.Err() == nil {
		err := cycle(ctx)
		delay := interval
		switch {
		case errors.Is(err, ErrBoundWriterWithdrawn):
			return
		case errors.Is(err, errBoundWriterUnknown):
			delay = retry
			retry = min(2*retry, 8*time.Second)
		default:
			retry = time.Second
		}
		if !wait(ctx, delay) {
			return
		}
	}
}
