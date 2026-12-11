//go:build linux

package tier1writer

import (
	"context"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

func (s *Server) stagedGrantRevalidation(ctx context.Context, lane GuardedDirWriterEnrollment, authority admission.StockProviderAuthority, operation string) (admission.GuardedDirGrantRevalidation, error) {
	var proof admission.GuardedDirGrantRevalidation
	a, source := lane.Route.Allocation, lane.Provider.Stock
	if lane.ObservePool == nil || lane.Fence == nil || lane.Fence.VerifyCurrent(ctx, a) != nil {
		return proof, ErrUnavailable
	}
	client, err := garmapi.NewManagedDemand(source.Endpoint, source.ManagedServerKeyPin, a.Controller, source.TLS, []string{authority.ProviderName}, []string{a.RepositoryID})
	if err != nil {
		return proof, err
	}
	defer client.Close()
	queue, err := client.Observe(ctx)
	if err != nil {
		return proof, err
	}
	// Keep the complete authenticated observation private until the SQLite
	// commit. Only the original pending stock instance may already cover this
	// job. GARM locks a queued job to its repository before it sends CREATE.
	// A foreign lock or ambiguous repository placement keeps the charge held.
	proof.Queued = func(row admission.DirLaneReservation, stock admission.GuardedDirStockOrigin, now time.Time, age time.Duration) bool {
		if row.RepositoryNumericID != lane.RepositoryNumericID || !slices.Contains(lane.AllowedWorkflowIDs, row.WorkflowDefinitionID) ||
			queue.SourceIdentity() != stock.StockSource || queue.StartedAt.IsZero() || queue.FinishedAt.Before(queue.StartedAt) ||
			queue.FinishedAt.After(now) || !now.Before(queue.StartedAt.Add(age)) {
			return false
		}
		for _, job := range queue.Jobs {
			if job.WorkflowJobID != row.WorkflowJobID || job.RepositoryID != a.RepositoryID || (job.Locked && !job.LockedByRepository()) || !slices.Contains(job.CandidatePoolIDs, row.Pool) {
				continue
			}
			if job.Locked && slices.ContainsFunc(queue.Jobs, func(other garmapi.QueuedJob) bool {
				return other.WorkflowJobID != job.WorkflowJobID && slices.Contains(other.CandidatePoolIDs, row.Pool)
			}) {
				return false
			}
			found := false
			for _, runner := range queue.Runners {
				if runner.RowID == stock.StockInstance {
					found = runner.Name == stock.Runner.Name && runner.Kind == "creating" && runner.ProviderName == authority.ProviderName && runner.PoolID == row.Pool
				} else if (job.Locked || runner.Kind == "creating" || runner.Kind == "idle") && slices.Contains(job.CandidatePoolIDs, runner.PoolID) {
					return false
				}
			}
			return found
		}
		return false
	}
	proof.Ownership, err = lane.ObservePool(ctx, authority)
	if err != nil {
		return proof, err
	}
	request, err := lane.Provider.Owner.Prepare(ctx, a)
	if err != nil || request.PreStart != nil {
		return proof, ErrUnavailable
	}
	proof.Lease, proof.Headroom, err = dirPlacementWitness(ctx, lane, request)
	if err != nil {
		return proof, err
	}
	proof.Pressure = s.readPlacementPressure(ctx, operation, authority)
	return proof, nil
}
