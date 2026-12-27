//go:build linux

package tier1writer

import (
	"context"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// Read through the same protected stock route used for grant revalidation.
func observeLaneQueue(ctx context.Context, lane GuardedDirWriterEnrollment, authority admission.StockProviderAuthority) (garmapi.DemandObservation, error) {
	if lane.Provider == nil {
		return garmapi.DemandObservation{}, ErrUnavailable
	}
	a, source := lane.Route.Allocation, lane.Provider.Stock
	client, err := garmapi.NewManagedDemand(source.Endpoint, source.ManagedServerKeyPin, a.Controller, source.TLS, []string{authority.ProviderName}, []string{a.RepositoryID})
	if err != nil {
		return garmapi.DemandObservation{}, err
	}
	defer client.Close()
	return client.Observe(ctx)
}

// ObservePendingBirthJob binds one managed queued job to the immutable GitHub
// repository and the numeric workflow definition on its parent run.
func (lane GuardedDirWriterEnrollment) ObservePendingBirthJob(ctx context.Context, b admission.Tier1BirthScope, requested admission.DirLaneReservation) (admission.DirLaneJobCheck, error) {
	if lane.QueuedWorkflowDefinitionID == nil || requested.Pool != b.Scope.PoolID || requested.RepositoryNumericID != b.Scope.RepositoryNumericID || requested.WorkflowDefinitionID <= 0 {
		return nil, ErrConflict
	}
	queue, err := observeLaneQueue(ctx, lane, b.Authority)
	if err != nil {
		return nil, err
	}
	eligible := slices.ContainsFunc(queue.Jobs, func(job garmapi.QueuedJob) bool {
		return job.RepositoryID == b.Scope.RepositoryID && job.WorkflowJobID == requested.WorkflowJobID && !job.Locked && slices.Contains(job.CandidatePoolIDs, requested.Pool)
	})
	if eligible {
		definition, err := lane.QueuedWorkflowDefinitionID(ctx, b.Scope.RepositoryID, requested.WorkflowJobID, b.Scope.RepositoryNumericID)
		if err != nil || definition != requested.WorkflowDefinitionID {
			return nil, ErrConflict
		}
	}
	return func(scope admission.Tier1BirthScope, row admission.DirLaneReservation, now time.Time) (time.Time, bool) {
		expiry := queue.StartedAt.Add(15 * time.Second)
		if row.Pool != requested.Pool || row.RepositoryNumericID != requested.RepositoryNumericID || row.WorkflowJobID != requested.WorkflowJobID || row.WorkflowDefinitionID != requested.WorkflowDefinitionID ||
			scope.ReceiptSHA256 != b.ReceiptSHA256 || queue.SourceIdentity() != scope.SourceIdentity || queue.StartedAt.IsZero() ||
			queue.FinishedAt.Before(queue.StartedAt) || queue.FinishedAt.After(now) || !expiry.After(now) {
			return time.Time{}, false
		}
		return expiry, eligible
	}, nil
}

func (s *Server) stagedGrantRevalidation(ctx context.Context, lane GuardedDirWriterEnrollment, authority admission.StockProviderAuthority, operation string) (admission.GuardedDirGrantRevalidation, error) {
	var proof admission.GuardedDirGrantRevalidation
	a := lane.Route.Allocation
	if lane.ObservePool == nil || lane.Fence == nil || lane.Fence.VerifyCurrent(ctx, a) != nil {
		return proof, ErrUnavailable
	}
	queue, err := observeLaneQueue(ctx, lane, authority)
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

// Re-read potential lenders through their own authenticated stock clients.
// Any demand, including an ambiguous lock, prevents lending that share.
// Nothing in this observation can retire existing work.
func (s *Server) observeLenders(ctx context.Context, act admission.Tier1ActivationSpec, borrower string) admission.LendingFence {
	var f admission.LendingFence
	p, e := s.store.BrokerPolicy(ctx)
	if e != nil || p.Sharing == nil || p.Sharing.Shares[borrower].Burst == 0 {
		return f
	}
	c := p.Sharing
	f = admission.LendingFence{Revision: p.Revision, Until: time.Now().Add(15 * time.Second), Free: map[string]bool{}}
	sample, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for _, repo := range p.Repositories {
		if repo.ID == borrower || !c.Shares[repo.ID].Lend {
			continue
		}
		ok := true
		for _, pool := range repo.Pools {
			b, found := act.CommissionedBirthScope(pool.ID)
			if !found || b.Scope.RepositoryID != repo.ID || b.Scope.Host != c.Host || s.SuspendedDirPools()[pool.ID] {
				ok = false
				break
			}
			s.mu.Lock()
			lane, found := s.dirLaneTemplates[laneTemplateKey{c.Host, pool.ID}]
			s.mu.Unlock()
			if !found || lane.RetainedOnly || lane.Rollout == nil || lane.Rollout.AuthorizeAdmission(c.Host, b.Scope.RepositoryNumericID, lane.AllowedWorkflowIDs) != nil {
				ok = false
				break
			}
			q, e := observeLaneQueue(sample, lane, b.Authority)
			if e != nil || q.SourceIdentity() != b.SourceIdentity || q.StartedAt.IsZero() || q.FinishedAt.Before(q.StartedAt) || q.FinishedAt.After(time.Now()) || q.Digest == "" || len(q.Jobs) > 0 {
				ok = false
				break
			}
			enabled := false
			for _, r := range q.Pools {
				if r.ID == pool.ID && r.Enabled {
					enabled = true
					break
				}
			}
			if !enabled {
				ok = false
				break
			}
			if until := q.StartedAt.Add(15 * time.Second); until.Before(f.Until) {
				f.Until = until
			}
		}
		if ok {
			f.Free[repo.ID] = true
		}
	}
	return f
}
