//go:build linux

package jobobserver

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

func TestBoundWriterRetriesUnknownThenStopsOnReplacement(t *testing.T) {
	pinned := admission.Tier1WriterAuthorityState{Generation: 7, AuthorityID: "original", Status: "active"}
	replaced := pinned
	replaced.Generation++
	type read struct {
		state admission.Tier1WriterAuthorityState
		err   error
	}
	reads := []read{
		{err: context.DeadlineExceeded},
		{err: admission.ErrTier1NotActivated},
		{state: pinned},
		{err: admission.ErrTier1NotActivated}, // loses authority before ingestion
		{state: pinned},
		{state: pinned},
		{state: replaced},
		{state: pinned}, // the stopped worker must not read/resume
	}
	n := 0
	check := boundWriterProbe(func(context.Context) (admission.Tier1ActivationRecord, admission.Tier1WriterAuthorityState, error) {
		r := reads[n]
		n++
		return admission.Tier1ActivationRecord{}, r.state, r.err
	}, 7, "original")
	var delays []time.Duration
	var started, settled int
	runBoundWriter(context.Background(), time.Minute, func(ctx context.Context) error {
		if err := check(ctx); err != nil {
			return err
		}
		started++
		if err := check(ctx); err != nil {
			return err
		}
		settled++
		return nil
	}, func(_ context.Context, delay time.Duration) bool {
		delays = append(delays, delay)
		return len(delays) < len(reads)
	})
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, time.Minute}
	if !reflect.DeepEqual(delays, want) || n != 7 || started != 2 || settled != 1 {
		t.Fatalf("delays = %v; reads = %d, started = %d, settled = %d", delays, n, started, settled)
	}
}

func TestBoundWriterCycleAndSettlementRefuseUnknownAuthority(t *testing.T) {
	// No database is provided: either path touching storage before receiving
	// positive authority makes the fixture fail rather than record anything.
	s := &Service{writerGeneration: 7}
	checks := 0
	check := func(context.Context) error {
		checks++
		return errBoundWriterUnknown
	}
	ctx := context.Background()
	if _, err := s.cycle(ctx, check); !errors.Is(err, errBoundWriterUnknown) {
		t.Fatalf("cycle = %v", err)
	}
	if err := s.recordExactJob(ctx, "permit", demandrepair.JobLifecycleObservation{}, check); !errors.Is(err, errBoundWriterUnknown) {
		t.Fatalf("settlement = %v", err)
	}
	if checks != 2 || !s.Latest().Incomplete {
		t.Fatalf("checks = %d, status = %+v", checks, s.Latest())
	}
}

func TestBoundWriterProbeDistinguishesWithdrawalAndAmbiguousReads(t *testing.T) {
	for _, tc := range []struct {
		name      string
		state     admission.Tier1WriterAuthorityState
		err, want error
	}{
		{"withdrawn", admission.Tier1WriterAuthorityState{Generation: 7, AuthorityID: "original", Status: "fenced"}, nil, errBoundWriterWithdrawn},
		{"different protected store ID", admission.Tier1WriterAuthorityState{}, admission.ErrTier1WriterAuthority, errBoundWriterWithdrawn},
		{"read failure", admission.Tier1WriterAuthorityState{}, admission.ErrTier1NotActivated, errBoundWriterUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := boundWriterProbe(func(context.Context) (admission.Tier1ActivationRecord, admission.Tier1WriterAuthorityState, error) {
				return admission.Tier1ActivationRecord{}, tc.state, tc.err
			}, 7, "original")
			if e := probe(context.Background()); !errors.Is(e, tc.want) {
				t.Fatalf("got %v, want %v", e, tc.want)
			}
		})
	}
}
