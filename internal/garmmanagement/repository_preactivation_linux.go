package garmmanagement

import (
	"context"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
)

var errRepositoryPreactivationUnavailable = errors.New("original registration and disabled pool observations unavailable or conflicting")

// repositoryPreactivationObservation joins historical registration and recent
// source observations. It is not an immutable live GARM↔GitHub binding, route,
// compare-and-set revision, grant, or permission to activate.
type repositoryPreactivationObservation struct {
	OriginRequestID               string
	Pool                          DisabledPoolFacts
	GitHubBeforeAt, GitHubAfterAt time.Time
}

// reviewRepositoryPreactivation has no installed caller or operator endpoint.
func (m *Manager) reviewRepositoryPreactivation(ctx context.Context, origin registrationOriginScope, stage DisabledPoolStageScope, github *demandobserver.RepositoryIdentityReader) (repositoryPreactivationObservation, error) {
	started := time.Now()
	refuse := func() (repositoryPreactivationObservation, error) {
		return repositoryPreactivationObservation{}, errRepositoryPreactivationUnavailable
	}
	sourceMatches := func() bool {
		return github.MatchesSourcePin(origin.GitHubSource, origin.GitHubHost, origin.Owner, origin.Name, origin.GitHubID)
	}
	if m == nil || m.journal == nil || m.remote == nil || ctx == nil || ctx.Err() != nil ||
		!origin.valid() || !stage.Valid() || origin.ForgeEndpoint != stage.ForgeEndpoint ||
		origin.Journal != m.journal.Lineage() || origin.Management != m.remote.ManagementIdentity() || !sourceMatches() {
		return refuse()
	}
	// Freeze the effective inherited deadline onto the monotonic clock.
	// A context's timer may not have set Err yet when the deadline passes.
	budget := 5 * time.Second
	if deadline, ok := ctx.Deadline(); ok && deadline.Sub(started) < budget {
		budget = deadline.Sub(started)
	}
	if budget <= 0 {
		return refuse()
	}
	expires := started.Add(budget)
	ctx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	current := func() bool {
		return m.journal.overviewReadPathMatches() && ctx.Err() == nil && time.Now().Before(expires)
	}
	if !current() {
		return refuse()
	}
	oldOrigin, err := m.readConfirmedRegistrationOrigin(ctx, origin)
	if err != nil || oldOrigin.AcknowledgedGARMUUID != stage.RepositoryID {
		return refuse()
	}
	oldStage, err := m.confirmedStage(ctx, stage.RequestID)
	if err != nil || oldStage.stage.RepositoryID != oldOrigin.AcknowledgedGARMUUID || oldStage.stage.PoolID != stage.PoolID ||
		oldStage.stage.ManagementIdentity != origin.Management || oldStage.stage.JournalLineage != origin.Journal ||
		!m.preactivationJournalOrder(ctx, oldOrigin.RequestID, stage.RequestID) || !current() {
		return refuse()
	}
	first, err := github.ReviewBeforeSource(ctx, current)
	if err != nil || !origin.sameGitHub(first) {
		return refuse()
	}
	pool, err := m.confirmedDisabledPoolBeforeSource(ctx, stage.RequestID, &stage, current)
	if err != nil || pool.RequestID != stage.RequestID || pool.RepositoryID != oldOrigin.AcknowledgedGARMUUID || pool.PoolID != stage.PoolID ||
		pool.ProviderName != oldStage.stage.ProviderName || pool.Protocol != oldStage.stage.Protocol ||
		pool.ForgeEndpointName != origin.ForgeEndpoint || pool.ManagementIdentity != origin.Management ||
		pool.JournalLineage != origin.Journal || pool.Generation != oldStage.stage.Generation ||
		pool.PoolFingerprint != oldStage.stage.PoolFingerprint || pool.SpecFingerprint != oldStage.stage.SpecFingerprint ||
		pool.ObservedAt.Before(first.ObservedAt) || pool.Enabled || !current() {
		return refuse()
	}
	last, err := github.ReviewBeforeSource(ctx, current)
	if err != nil || !origin.sameGitHub(last) || last.ObservedAt.Before(pool.ObservedAt) {
		return refuse()
	}
	// Both prior local records and the unresolved barrier are rechecked
	// after source IO. This cannot fence a subsequent source change.
	newOrigin, err := m.readConfirmedRegistrationOrigin(ctx, origin)
	if err != nil || newOrigin != oldOrigin {
		return refuse()
	}
	newStage, err := m.confirmedStage(ctx, stage.RequestID)
	if err != nil || newStage.signature != oldStage.signature || !m.preactivationJournalOrder(ctx, oldOrigin.RequestID, stage.RequestID) ||
		!origin.sameGitHub(first) || !origin.sameGitHub(last) || !sourceMatches() || !current() {
		return refuse()
	}
	return repositoryPreactivationObservation{OriginRequestID: oldOrigin.RequestID, Pool: pool, GitHubBeforeAt: first.ObservedAt, GitHubAfterAt: last.ObservedAt}, nil
}

func (m *Manager) readConfirmedRegistrationOrigin(ctx context.Context, scope registrationOriginScope) (registrationOriginRecord, error) {
	id := scope.key()
	plan := registrationOriginIntent{registrationOriginProtocol, scope}
	hash, err := requestHash(id, id, scope.Recipe, "repository", registrationOriginReason, plan)
	if err != nil {
		return registrationOriginRecord{}, err
	}
	// replay is the existing journal read, not a repeat of the upstream operation.
	raw, exists, err := m.journal.replay(ctx, id, hash)
	if err != nil || !exists || len(raw) == 0 || len(raw) > 4096 {
		return registrationOriginRecord{}, ErrJournal
	}
	return m.historicalRegistrationOrigin(ctx, registrationOriginRecord{Protocol: plan.Protocol, RequestID: id, Scope: scope}, hash, raw)
}

// Each original write has to vacate the one unresolved slot before a later
// intent can be written. The stage cannot predate the original registration.
func (m *Manager) preactivationJournalOrder(ctx context.Context, origin, stage string) bool {
	var ordered bool
	err := m.journal.db.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM intents r JOIN intents s ON s.request_id=? AND s.state='confirmed'
 WHERE r.request_id=? AND r.state='confirmed' AND r.sequence < s.sequence
 AND NOT EXISTS(SELECT 1 FROM intents WHERE state IN ('pending','unknown'))
)`, stage, origin).Scan(&ordered)
	return err == nil && ordered
}
