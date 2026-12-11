package main

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Use the existing exact GitHub repository enrollment. Read-only observations
// never provision runners or advance a retirement and share no writer token.
func startDirFleetHistory(ctx context.Context, srv *tier1writer.Server, cfg writerServeConfig) (*adminview.CIHealthSnapshot, func(), error) {
	if cfg.GuardedDirJobs == nil || srv == nil {
		return nil, nil, errConfig
	}
	_, authority, err := srv.Store().LookupTier1Activation(ctx)
	if err != nil || authority.Status != "active" || authority.AuthorityID != srv.AuthorityID() {
		return nil, nil, errConfig
	}
	source, err := openWriterLifecycleSource(*cfg.GuardedDirJobs)
	if err != nil {
		return nil, nil, err
	}
	var scopes []adminview.CIHealthRepository
	var repos []string
	for _, r := range source.Repositories() {
		scopes = append(scopes, adminview.CIHealthRepository{Source: source.SourceID(), RepositoryID: r.GitHubID})
		repos = append(repos, r.GarmID)
	}
	snapshot, err := adminview.NewCIHealthSnapshot(scopes)
	if err != nil {
		source.Close()
		return nil, nil, err
	}
	life, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	sampled := make(chan struct{})
	go func() { defer close(sampled); sampleDirFleet(life, srv, authority.Generation) }()
	go func() {
		defer close(done)
		defer source.Close()
		defer snapshot.Stop()
		timer := time.NewTimer(0)
		defer timer.Stop()
		// Each pass uses the timing reader's existing four-repository budget.
		// Rotate larger enrollments and retain witnesses only within the batch.
		const perPass = 4
		continuations := make([]*cihealthsource.ActiveContinuation, (len(repos)+perPass-1)/perPass)
		queues := make([]cihealthsource.QueueSightings, len(continuations))
		batch := 0
		for {
			select {
			case <-life.Done():
				return
			case <-timer.C:
				end := time.Now().UTC().Truncate(time.Second)
				first := batch * perPass
				selected := repos[first:min(first+perPass, len(repos))]
				cycle, err := cihealthsource.ReadCycleContinuing(life, source, selected, end.Add(-24*time.Hour), end, continuations[batch])
				cycle = queues[batch].Observe(cycle)
				continuations[batch] = nil
				if err != nil || cycle.State() == cihealthsource.CycleUnavailable || snapshot.PublishDirFleetTiming(life, cycle, source, srv.Store()) != nil {
					snapshot.Withdraw()
				} else {
					continuations[batch] = cycle.ActiveContinuation()
				}
				batch = (batch + 1) % len(continuations)
				timer.Reset(4 * time.Minute)
			}
		}
	}()
	return snapshot, func() { cancel(); <-done; <-sampled }, nil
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
