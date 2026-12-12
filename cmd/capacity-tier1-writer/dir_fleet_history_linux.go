package main

import (
	"context"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Use the existing exact GitHub repository enrollment. Read-only observations
// never provision runners or advance a retirement and share no writer token.
func startDirFleetHistory(ctx context.Context, srv *tier1writer.Server, jobs *demandobserver.FleetJobSources, ready <-chan struct{}) (*adminview.CIHealthSnapshot, *adminview.CISizingSnapshot, func(), error) {
	if jobs == nil || srv == nil {
		return nil, nil, nil, errConfig
	}
	_, authority, err := srv.Store().LookupTier1Activation(ctx)
	if err != nil || authority.Status != "active" || authority.AuthorityID != srv.AuthorityID() {
		return nil, nil, nil, errConfig
	}
	snapshot, sizing, err := adminview.NewDirFleetSnapshots(jobs)
	if err != nil {
		return nil, nil, nil, err
	}
	life, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	sampled := make(chan struct{})
	go func() { defer close(sampled); sampleDirFleet(life, srv, authority.Generation) }()
	go func() {
		defer close(done)
		defer snapshot.Stop()
		defer sizing.Stop()
		// Let startup restore every committed bundle before taking the first
		// immutable reader. Don't consume an entire polling interval on a
		// partially restored repository list.
		select {
		case <-life.Done():
			return
		case <-ready:
		}
		timer := time.NewTimer(0)
		defer timer.Stop()
		// Each pass uses the timing reader's existing four-repository budget.
		// Rotate larger enrollments and retain witnesses only within the batch.
		const perPass = 4
		var source *demandobserver.CIHealthSource
		var repos []string
		var continuations []*cihealthsource.ActiveContinuation
		var queues []cihealthsource.QueueSightings
		batch := 0
		for {
			select {
			case <-life.Done():
				return
			case <-timer.C:
				// A new approved reader means a new source instance even when
				// the API origin is unchanged. Never carry one-use witnesses or
				// queue sightings between instances.
				if next := jobs.HistoryReader(); next != source {
					source = next
					repos = nil
					for _, repo := range source.Repositories() {
						repos = append(repos, repo.GarmID)
					}
					continuations = make([]*cihealthsource.ActiveContinuation, (len(repos)+perPass-1)/perPass)
					queues = make([]cihealthsource.QueueSightings, len(continuations))
					batch %= len(continuations)
				}
				if !source.LifetimeActive() {
					timer.Reset(4 * time.Minute)
					continue
				}
				end := time.Now().UTC().Truncate(time.Second)
				first := batch * perPass
				selected := repos[first:min(first+perPass, len(repos))]
				cycle, err := cihealthsource.ReadCycleContinuing(life, source, selected, end.Add(-24*time.Hour), end, continuations[batch])
				cycle = queues[batch].Observe(cycle)
				continuations[batch] = nil
				if err != nil || cycle.State() == cihealthsource.CycleUnavailable || snapshot.PublishDirFleetTiming(life, cycle, source, srv.Store()) != nil {
					snapshot.Withdraw()
					sizing.Withdraw()
				} else {
					continuations[batch] = cycle.ActiveContinuation()
					publishDirFleetSizing(life, srv.Store(), source, sizing, end)
				}
				batch = (batch + 1) % len(continuations)
				timer.Reset(4 * time.Minute)
			}
		}
	}()
	return snapshot, sizing, func() { cancel(); <-done; <-sampled }, nil
}

func publishDirFleetSizing(ctx context.Context, store *admission.SQLiteStore, source *demandobserver.CIHealthSource, sizing *adminview.CISizingSnapshot, at time.Time) {
	if store == nil || source == nil || sizing == nil {
		return
	}
	scope, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	advisories, err := adminview.BuildDirFleetSizingAdvisories(scope, store, source, nil, at)
	if err != nil || len(advisories) == 0 || scope.Err() != nil {
		sizing.Withdraw()
		return
	}
	if err := sizing.PublishCohorts(at, advisories); err != nil {
		sizing.Withdraw()
	}
}

// Sampling uses the existing writer-to-owner mTLS path. Independent deadline
// and concurrency bounds keep an unreachable server off the lifecycle path.
func sampleDirFleet(ctx context.Context, srv *tier1writer.Server, generation uint64) {
	ticker := time.NewTicker(cihealth.NativeOwnerCounterCadence)
	defer ticker.Stop()
	for {
		routes := srv.GuardedDirRoutes()
		var workers sync.WaitGroup
		input := make(chan admission.GuardedDirRoute)
		for range min(8, len(routes)) {
			workers.Go(func() {
				for route := range input {
					probe, cancel := context.WithTimeout(ctx, 3*time.Second)
					_ = srv.SampleGuardedDirCounters(probe, route, generation)
					cancel()
				}
			})
		}
		for _, route := range routes {
			if ctx.Err() != nil {
				break
			}
			input <- route
		}
		close(input)
		workers.Wait()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
