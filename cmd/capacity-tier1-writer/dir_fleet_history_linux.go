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
func startDirFleetHistory(ctx context.Context, srv *tier1writer.Server, jobs *demandobserver.FleetJobSources, ready <-chan struct{}, capture *fleetCapture) (*adminview.CIHealthSnapshot, *adminview.CISizingSnapshot, func(), error) {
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
		var source *demandobserver.CIHealthSource
		var repos []string
		var continuations []*cihealthsource.ActiveContinuation
		var queues []cihealthsource.QueueSightings
		const perPass = cihealthsource.FleetPollRepositories
		batch := 0
		for {
			select {
			case <-life.Done():
				return
			case <-timer.C:
				started := time.Now()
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
				}
				if !source.LifetimeActive() || len(repos) == 0 {
					snapshot.Withdraw()
					sizing.Withdraw()
					timer.Reset(4 * time.Minute)
					continue
				}
				batch %= len(continuations)
				first := batch * perPass
				selected := repos[first:min(first+perPass, len(repos))]
				end := time.Now().UTC().Truncate(time.Second)
				cycle, err := cihealthsource.ReadFleetCycle(life, source, selected, end.Add(-24*time.Hour), end, continuations[batch])
				cycle = queues[batch].Observe(cycle)
				continuations[batch] = nil
				interval := cihealthsource.FleetPollInterval
				if err != nil || cycle.State() == cihealthsource.CycleUnavailable || snapshot.PublishDirFleetTiming(life, cycle, source, srv.Store()) != nil {
					snapshot.Withdraw()
					sizing.Withdraw()
					interval = 4 * time.Minute
				} else {
					continuations[batch] = cycle.ActiveContinuation()
					if capture != nil && len(capture.config.Workflows) > 0 {
						capture.recordCycle(life, source, cycle)
					}
					publishDirFleetSizing(life, srv.Store(), source, sizing, time.Now().UTC())
				}
				batch++
				// Measure from the actual start. Never catch up missed ticks or
				// overlap reads. The reader's independent rate gate still applies.
				timer.Reset(interval - time.Since(started))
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
	if err := sizing.PublishDirFleetSizing(source, at, advisories); err != nil {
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
