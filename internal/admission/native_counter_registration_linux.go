package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

// NativeCounterRegistrationFacts is the immutable original ledger projection
// for one protected JIT runner registration. It carries no workload descriptor,
// process epoch, or exclusive-window proof; a trusted owner must bind it to an
// independently held original workload capability before producing counters.
type NativeCounterRegistrationFacts struct {
	Placement    cihealth.ExecutionPlacement
	PermitID     string
	ResourceID   string
	DomainID     string
	PolicyDigest string
	InstanceName string
	Enrolled     cihealth.EnrolledRowScope
	Row          cihealth.StockRowEvidence
	BoundAt      time.Time
}

// NativeCounterRegistration joins reported GitHub job identity to the original
// stored JIT row, not to whoever currently uses its name. It does not obtain a
// workload descriptor or establish physical identity. A future consumer must
// revoke it on loss of independent original-owner custody, on replacement, or
// on restart. It cannot establish a comparable clock, exclusive execution,
// cgroup continuity, or satisfy jobcounters.Dossier.Current by itself.
type NativeCounterRegistration struct {
	state *counterRegistrationState
}
type counterRegistrationState struct {
	placement                                            cihealth.ExecutionPlacement
	mu                                                   sync.Mutex
	ctx                                                  context.Context
	source                                               *demandrepair.CIHealthSource
	permit, resource, repository, stockSource, row, pool string
	githubSource                                         string
	domainID, policyDigest, controllerID, providerName   string
	ownershipFingerprint, instanceName                   string
	githubRepo, runner, checkRunID                       int64
	boundAt, runnerObservedAt                            time.Time
	job                                                  cihealth.JobKey
	start, attachedAt                                    time.Time
	completed                                            bool
	store                                                *SQLiteStore
	revoked                                              bool
}

// Registration deadlines bound local custody separately from the source
// receipt's clocks. Do not rely on a cancellation timer to have fired yet.
func counterRegistrationLive(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	deadline, bounded := ctx.Deadline()
	return !bounded || time.Now().Before(deadline)
}

// currentLocked requires the registration's mutex. It does not call a source
// or touch the ledger.
func (s *counterRegistrationState) currentLocked() bool {
	return !s.revoked && !s.store.closed.Load() && !s.store.poisoned.Load() && counterRegistrationLive(s.ctx)
}

// OpenNativeCounterRegistration revalidates the immutable, original protected
// JIT lineage before accepting an independently identified provider resource.
// This may be opened before assignment. A name, guessed job, arbitrary
// GitHub receipt or ephemeral stock inventory cannot create the binding.
// The matching resource ID is a ledger join key, not a replacement for an
// independently held original-workload capability.
func (s *SQLiteStore) OpenNativeCounterRegistration(ctx context.Context, permit, originalResourceID string, source *demandrepair.CIHealthSource) (NativeCounterRegistration, error) {
	return s.openNativeCounterRegistration(ctx, permit, originalResourceID, source, 0)
}

// OpenNativeCounterCheckRunRegistration is the opt-in original registration
// for an independently pinned pre-step Worker Check Run. BindActive requires
// the corresponding sealed GitHub receipt on every read of this handle; a
// numeric Actions job receipt cannot substitute for it. The caller still owns
// trusted Worker pin provenance and workload custody. This join supplies no
// clock, sample, runtime authority, or publisher.
func (s *SQLiteStore) OpenNativeCounterCheckRunRegistration(ctx context.Context, permit, originalResourceID string, source *demandrepair.CIHealthSource, checkRunID int64) (NativeCounterRegistration, error) {
	if checkRunID <= 0 {
		return NativeCounterRegistration{}, ErrNativeJob
	}
	return s.openNativeCounterRegistration(ctx, permit, originalResourceID, source, checkRunID)
}

func (s *SQLiteStore) openNativeCounterRegistration(ctx context.Context, permit, originalResourceID string, source *demandrepair.CIHealthSource, checkRunID int64) (NativeCounterRegistration, error) {
	if s == nil || !counterRegistrationLive(ctx) || permit == "" || originalResourceID == "" || source == nil {
		return NativeCounterRegistration{}, ErrNativeJob
	}
	var b NativeRunnerBinding
	var poolFingerprint string
	var placement cihealth.ExecutionPlacement
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		b, err = nativeRunnerBinding(tx, permit)
		if err != nil {
			return err
		}
		var profileRaw string
		if err = tx.QueryRow("SELECT payload FROM broker_pool_profiles WHERE record_sequence=?", b.ProfileSequence).Scan(&profileRaw); err != nil {
			return ErrNativeJob
		}
		var profile BrokerPoolProfile
		if json.Unmarshal([]byte(profileRaw), &profile) != nil || !bindingFingerprint(profile.PoolFingerprint) {
			return ErrNativeJob
		}
		poolFingerprint = profile.PoolFingerprint
		original, _, err := nativeEnvelopeRecord(tx, permit)
		if err != nil {
			return err
		}
		placement = cihealth.ExecutionPlacement{Server: original.Host, Profile: profile.SizeProfile, Revision: profile.Sequence, RunnerID: b.Runner.RunnerID}
		// A broken or terminal row must not be read as "never completed".
		var terminal bool
		err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM native_job_observations WHERE permit_id=? AND state='completed') OR EXISTS(SELECT 1 FROM audit WHERE request_key=? AND kind='native_job_completed')", permit, permit).Scan(&terminal)
		if err != nil || terminal {
			return ErrNativeJob
		}
		return nil
	})
	if err != nil || b.ResourceID != originalResourceID || b.PermitID != permit || !counterRegistrationLive(ctx) {
		return NativeCounterRegistration{}, ErrNativeJob
	}
	var repoID int64
	for _, repo := range source.Repositories() {
		if repo.GarmID == b.Instance.Repository && "https://"+repo.Host+"/"+repo.Owner+"/"+repo.Name == b.Runner.GitHubURL {
			if repoID != 0 || repo.GitHubID <= 0 {
				return NativeCounterRegistration{}, ErrNativeJob
			}
			repoID = repo.GitHubID
		}
	}
	sourceID := source.SourceID()
	if repoID <= 0 || sourceID == "" || !counterRegistrationLive(ctx) {
		return NativeCounterRegistration{}, ErrNativeJob
	}
	return NativeCounterRegistration{&counterRegistrationState{
		placement: placement, ctx: ctx, store: s, source: source, permit: permit, resource: b.ResourceID,
		repository: b.Instance.Repository, stockSource: b.StockSourceIdentity, row: b.Instance.ID, pool: b.Instance.Pool,
		githubSource: sourceID, domainID: b.DomainID, policyDigest: b.PolicyDigest,
		controllerID: b.Runner.ControllerID, providerName: b.Instance.Provider,
		ownershipFingerprint: poolFingerprint, instanceName: b.Instance.Name,
		githubRepo: repoID, runner: b.Runner.RunnerID, checkRunID: checkRunID,
		boundAt: b.BoundAt.UTC(), runnerObservedAt: b.Runner.ObservedAt.UTC(),
	}}, nil
}

// Current rechecks local registration liveness without I/O or ledger access.
func (r NativeCounterRegistration) Current() bool {
	s := r.state
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentLocked()
}

// Facts returns the immutable ledger-verified original registration metadata
// only while local registration custody remains current.
func (r NativeCounterRegistration) Facts() (NativeCounterRegistrationFacts, bool) {
	s := r.state
	if s == nil {
		return NativeCounterRegistrationFacts{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.currentLocked() {
		return NativeCounterRegistrationFacts{}, false
	}
	enrolled := cihealth.EnrolledRowScope{
		GitHubSource:         s.githubSource,
		GitHubRepositoryID:   s.githubRepo,
		SourceIdentity:       s.stockSource,
		ControllerID:         s.controllerID,
		RepositoryID:         s.repository,
		PoolID:               s.pool,
		ProviderName:         s.providerName,
		OwnershipFingerprint: s.ownershipFingerprint,
	}
	row := cihealth.StockRowEvidence{
		SourceIdentity:       s.stockSource,
		ControllerID:         s.controllerID,
		RepositoryID:         s.repository,
		PoolID:               s.pool,
		RowID:                s.row,
		ProviderName:         s.providerName,
		OwnershipFingerprint: s.ownershipFingerprint,
		AgentID:              s.runner,
		ObservedAt:           s.runnerObservedAt,
	}
	return NativeCounterRegistrationFacts{
		Placement: s.placement, PermitID: s.permit,
		ResourceID:   s.resource,
		DomainID:     s.domainID,
		PolicyDigest: s.policyDigest,
		InstanceName: s.instanceName,
		Enrolled:     enrolled,
		Row:          row,
		BoundAt:      s.boundAt,
	}, true
}

// Revoke permanently invalidates all copies and observations, without I/O.
func (r NativeCounterRegistration) Revoke() {
	if s := r.state; s != nil {
		s.mu.Lock()
		s.revoked = true
		s.mu.Unlock()
	}
}

// ActiveCounterAssignmentFacts is a short-lived positive job-to-original-runner
// observation. The start in its facts is the GitHub clock, not a local counter
// or lease start. Attestation of sample coverage is a separate operation.
type ActiveCounterAssignmentFacts struct {
	Job                               cihealth.JobKey
	RunnerAgentID                     int64
	CheckRunID                        int64 // zero for a numeric-only registration
	StartedAt, ObservedAt, AttachedAt time.Time
}

// NativeCounterAssignment rechecks the sealed source receipt and local owner on each read.
type NativeCounterAssignment struct {
	read func() (ActiveCounterAssignmentFacts, bool)
}

func (a NativeCounterAssignment) Facts() (ActiveCounterAssignmentFacts, bool) {
	if a.read == nil {
		return ActiveCounterAssignmentFacts{}, false
	}
	return a.read()
}

// BindActive joins a concrete GitHub attempt/jobs receipt to the original
// numeric registration. A contradictory job on the same runner revokes this
// handle and every existing observation, even if the new report comes later.
func (r NativeCounterRegistration) BindActive(receipt demandrepair.ActiveRunnerAssignment) (NativeCounterAssignment, bool) {
	s := r.state
	if s == nil {
		return NativeCounterAssignment{}, false
	}
	read := func() (ActiveCounterAssignmentFacts, bool) {
		return s.observe(func() (demandrepair.CIRunnerAssignmentFacts, bool) {
			if s.checkRunID == 0 {
				return receipt.Facts(s.source, s.repository)
			}
			return receipt.FactsForCheckRun(s.source, s.repository, s.checkRunID)
		})
	}
	if _, ok := read(); !ok {
		return NativeCounterAssignment{}, false
	}
	return NativeCounterAssignment{read}, true
}

func (s *counterRegistrationState) observe(read func() (demandrepair.CIRunnerAssignmentFacts, bool)) (ActiveCounterAssignmentFacts, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.currentLocked() {
		return ActiveCounterAssignmentFacts{}, false
	}
	// Unseal only after reaching the serialized transition. The concrete
	// assignment receipt performs clock/source checks and no I/O.
	f, ok := read()
	if !ok || !s.currentLocked() || f.RepositoryID != s.githubRepo || f.RunnerID != s.runner {
		return ActiveCounterAssignmentFacts{}, false
	}
	key := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: f.SourceID, RepositoryID: f.RepositoryID, WorkflowID: f.WorkflowID, RunID: f.RunID, Attempt: f.Attempt}, JobID: f.JobID}
	// Cross-source timestamp comparisons reject apparent contradictions;
	// passing them does not prove a causal timing bound between the clocks.
	if f.StartedAt.Before(s.boundAt) || s.job.JobID != 0 && (s.job != key || !s.start.Equal(f.StartedAt)) {
		s.revoked = true
		return ActiveCounterAssignmentFacts{}, false
	}
	if s.completed {
		return ActiveCounterAssignmentFacts{}, false
	}
	if s.job.JobID == 0 {
		s.attachedAt = time.Now().UTC()
	}
	s.job, s.start = key, f.StartedAt
	return ActiveCounterAssignmentFacts{Job: key, RunnerAgentID: f.RunnerID, CheckRunID: s.checkRunID, StartedAt: f.StartedAt, ObservedAt: f.ObservedAt, AttachedAt: s.attachedAt}, true
}

// JoinCounterCompletion checks the original register and exact #500 completion,
// without relying on a fresh running GARM row after teardown. The first
// assignment MUST have been observed while active. This independently
// corroborates endpoints only; neither endpoint grants a counter interval.
func (s *SQLiteStore) JoinCounterCompletion(ctx context.Context, r NativeCounterRegistration, receipt demandrepair.ExactJobCompletion) (CompletedRunnerObservation, error) {
	b := r.state
	if s == nil || b == nil || b.store != s || !counterRegistrationLive(ctx) {
		return CompletedRunnerObservation{}, ErrNativeJob
	}
	b.mu.Lock()
	eligible := b.currentLocked() && b.job.JobID != 0
	b.mu.Unlock()
	if !eligible || !counterRegistrationLive(ctx) {
		return CompletedRunnerObservation{}, ErrNativeJob
	}
	o, err := s.ObserveCompletedRunner(ctx, b.permit, b.resource, b.source, receipt)
	if err != nil {
		return CompletedRunnerObservation{}, err
	}
	f, ok := o.Facts()
	if !ok {
		return CompletedRunnerObservation{}, ErrNativeJob
	}
	current := func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		if !b.currentLocked() || !counterRegistrationLive(ctx) || b.job.JobID == 0 {
			return false
		}
		// As with active assignment, do not carry an unsealed receipt
		// across the mutex wait or a local custody deadline.
		auth, ok := o.Facts()
		if !ok || auth != f || !b.currentLocked() || !counterRegistrationLive(ctx) {
			return false
		}
		if !f.CompletedAt.After(b.attachedAt) || f.Job != b.job || f.RunnerID != b.runner || !f.StartedAt.Equal(b.start) || f.ResourceID != b.resource || f.StockSourceID != b.stockSource || f.StockInstanceUUID != b.row || f.StockPoolUUID != b.pool {
			b.revoked = true
			return false
		}
		b.completed = true
		return true
	}
	if !current() {
		return CompletedRunnerObservation{}, ErrNativeJob
	}
	return CompletedRunnerObservation{facts: f, current: current}, nil
}
