package garmmanagement

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

var errRepositoryPreactivationUnavailable = errors.New("original registration and disabled pool observations unavailable or conflicting")

const repositoryPreactivationAuditLimit = 4096

// RepositoryPreactivationReview is a read-only observation. It contains no
// credentials, untrusted display names, generation or authorization token.
// Its successful fixed shape cannot be used as a writer grant.
type RepositoryPreactivationReview struct {
	RegistrationAcknowledged bool      `json:"registration_acknowledged"`
	PoolDisabled             bool      `json:"pool_disabled"`
	ActivationAllowed        bool      `json:"activation_allowed"`
	PoolObservedAt           time.Time `json:"pool_observed_at"`
}

// RepositoryPreactivationReviewer freezes one reviewed original and stage.
// The request selects neither a target nor any upstream credential.
type RepositoryPreactivationReviewer struct {
	manager         *Manager
	originRequestID string
	stage           DisabledPoolStageScope
	github          *demandobserver.RepositoryIdentityReader
	manual          *manualRepositoryPlan
	inFlight        atomic.Bool
}

func NewRepositoryPreactivationReviewer(m *Manager, originRequestID string, stage DisabledPoolStageScope, github *demandobserver.RepositoryIdentityReader) (*RepositoryPreactivationReviewer, error) {
	if m == nil || m.journal == nil || m.remote == nil || !ValidRepositoryPreactivationRequestID(originRequestID, stage) ||
		!github.MatchesGARMRepositoryLocator(stage.RepositoryID) {
		return nil, errRepositoryPreactivationUnavailable
	}
	return &RepositoryPreactivationReviewer{manager: m, originRequestID: originRequestID, stage: stage, github: github}, nil
}

func ValidRepositoryPreactivationRequestID(id string, stage DisabledPoolStageScope) bool {
	return originUUID(id) && id != stage.RequestID && stage.Valid()
}

func (r *RepositoryPreactivationReviewer) Review(ctx context.Context) (RepositoryPreactivationReview, error) {
	var none RepositoryPreactivationReview
	if r == nil || r.manager == nil || ctx == nil || ctx.Err() != nil || !r.inFlight.CompareAndSwap(false, true) {
		return none, errRepositoryPreactivationUnavailable
	}
	defer r.inFlight.Store(false)
	observed, err := r.manager.reviewOriginalRepositoryPreactivation(ctx, r.originRequestID, nil, r.stage, r.github)
	if err != nil {
		return none, errRepositoryPreactivationUnavailable
	}
	return RepositoryPreactivationReview{RegistrationAcknowledged: true, PoolDisabled: true, PoolObservedAt: observed.Pool.ObservedAt}, nil
}

// repositoryPreactivationObservation joins historical registration and recent
// source observations. It is not an immutable live GARM↔GitHub binding, route,
// compare-and-set revision, grant, or permission to activate.
type repositoryPreactivationObservation struct {
	OriginRequestID               string
	Pool                          DisabledPoolFacts
	GitHubBeforeAt, GitHubAfterAt time.Time
	GitHubID, GitHubOwnerID       int64
	GitHubSource                  string
}

func (m *Manager) reviewRepositoryPreactivation(ctx context.Context, origin registrationOriginScope, stage DisabledPoolStageScope, github *demandobserver.RepositoryIdentityReader) (repositoryPreactivationObservation, error) {
	if !origin.valid() {
		return repositoryPreactivationObservation{}, errRepositoryPreactivationUnavailable
	}
	return m.reviewOriginalRepositoryPreactivation(ctx, origin.key(), &origin, stage, github)
}

// No manager gate or write connection is held by this optional diagnostic.
func (m *Manager) reviewOriginalRepositoryPreactivation(ctx context.Context, originID string, expected *registrationOriginScope, stage DisabledPoolStageScope, github *demandobserver.RepositoryIdentityReader, manual ...*manualRepositoryPlan) (repositoryPreactivationObservation, error) {
	started := time.Now()
	refuse := func() (repositoryPreactivationObservation, error) {
		return repositoryPreactivationObservation{}, errRepositoryPreactivationUnavailable
	}
	if m == nil || m.journal == nil || m.remote == nil || ctx == nil || ctx.Err() != nil ||
		!ValidRepositoryPreactivationRequestID(originID, stage) || !github.MatchesGARMRepositoryLocator(stage.RepositoryID) {
		return refuse()
	}
	source, ok := m.remote.(guardedDisabledPoolObserver)
	if !ok {
		return refuse()
	}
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
	db, err := m.journal.openOverviewRead()
	if err != nil {
		return refuse()
	}
	defer db.Close()
	oldOrigin, oldStage, err := m.readPreactivationPair(ctx, db, originID, stage, manual...)
	origin := oldOrigin.Scope
	sourceMatches := func() bool {
		return github.MatchesGARMRepositoryLocator(stage.RepositoryID) &&
			github.MatchesSourcePin(origin.GitHubSource, origin.GitHubHost, origin.Owner, origin.Name, origin.GitHubID)
	}
	if err != nil || (expected != nil && origin != *expected) || !sourceMatches() || !current() {
		return refuse()
	}
	first, err := github.ReviewBeforeSource(ctx, current)
	if err != nil || !origin.sameGitHub(first) {
		return refuse()
	}
	if len(manual) == 1 && manual[0] != nil {
		remote, ok := m.remote.(*garmapi.ManagementClient)
		if !ok || remote.VerifyStockRegistrationHandoff(ctx, manual[0].readback(), current, false) != nil {
			return refuse()
		}
	}
	observed, err := source.ObserveDisabledRepoPoolBeforeSource(ctx, stage.RepositoryID, stage.PoolID, oldStage.spec, current)
	if err != nil || observed.ForgeEndpointName != origin.ForgeEndpoint {
		return refuse()
	}
	pool, err := validateDisabledPoolFacts(ctx, oldStage, observed)
	if err != nil || pool.ObservedAt.Before(first.ObservedAt) || !current() {
		return refuse()
	}
	last, err := github.ReviewBeforeSource(ctx, current)
	if err != nil || !origin.sameGitHub(last) || last.ObservedAt.Before(pool.ObservedAt) {
		return refuse()
	}
	// Both prior records and the unresolved barrier are checked afresh in
	// one consistent snapshot. This cannot fence a subsequent source change.
	newOrigin, newStage, err := m.readPreactivationPair(ctx, db, originID, stage, manual...)
	if err != nil || newOrigin != oldOrigin || newStage.signature != oldStage.signature ||
		!origin.sameGitHub(first) || !origin.sameGitHub(last) || !sourceMatches() || !current() {
		return refuse()
	}
	return repositoryPreactivationObservation{OriginRequestID: oldOrigin.RequestID, Pool: pool, GitHubBeforeAt: first.ObservedAt, GitHubAfterAt: last.ObservedAt,
		GitHubID: origin.GitHubID, GitHubOwnerID: origin.GitHubOwnerID, GitHubSource: origin.GitHubSource}, nil
}

func (m *Manager) readPreactivationPair(ctx context.Context, db *sql.DB, id string, scope DisabledPoolStageScope, manual ...*manualRepositoryPlan) (registrationOriginRecord, confirmedStage, error) {
	var none registrationOriginRecord
	var noStage confirmedStage
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return none, noStage, err
	}
	defer tx.Rollback()
	if repositoryReviewAuditBound(ctx, tx) != nil {
		return none, noStage, ErrJournal
	}
	original, err := m.readStockStageRegistration(ctx, tx, id, scope.RepositoryID, scope.ForgeEndpoint, manual...)
	if err != nil {
		return none, noStage, ErrJournal
	}
	plan := original.Scope
	stage, err := m.confirmedStageRead(ctx, tx, scope.RequestID)
	if err != nil || stage.stage.RepositoryID != scope.RepositoryID || stage.stage.PoolID != scope.PoolID ||
		stage.stage.ManagementIdentity != plan.Management || stage.stage.JournalLineage != plan.Journal {
		return none, noStage, ErrJournal
	}
	// Require the exact captured pool UUID receipt, with no invented result
	// from current GET bytes. The original registration confirmation precedes
	// the disabled creation's initial intent, capture, and confirmation.
	captured := stage.stage
	captured.Generation, captured.PoolFingerprint, captured.DisabledReadback = 0, "", false
	var ordered bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM intents r JOIN intents s ON s.request_id=?
 JOIN audit registered ON registered.request_id=r.request_id AND registered.kind='confirmed' AND registered.observation_json=r.result_json
 JOIN audit first ON first.request_id=s.request_id AND first.kind='intent_committed' AND first.observation_json IS NULL
 JOIN audit ack ON ack.request_id=s.request_id AND ack.kind='disabled_pool_uuid_received' AND ack.observation_json=?
 JOIN audit final ON final.request_id=s.request_id AND final.kind='confirmed' AND final.observation_json=s.result_json
 WHERE r.request_id=? AND r.sequence<s.sequence
 AND registered.sequence<first.sequence AND first.sequence<ack.sequence AND ack.sequence<final.sequence
 AND (SELECT count(*) FROM audit a WHERE a.request_id=s.request_id AND a.kind='intent_committed')=1
 AND (SELECT count(*) FROM audit a WHERE a.request_id=s.request_id AND a.kind='disabled_pool_uuid_received')=1
 AND (SELECT count(*) FROM audit a WHERE a.request_id=s.request_id AND a.kind='confirmed')=1
)`, scope.RequestID, encoded(captured), id).Scan(&ordered)
	if err != nil || !ordered || tx.Commit() != nil {
		return none, noStage, ErrJournal
	}
	return original, stage, nil
}

func (m *Manager) readStockStageRegistration(ctx context.Context, tx *sql.Tx, id, repoID, forge string, manual ...*manualRepositoryPlan) (registrationOriginRecord, error) {
	if len(manual) == 1 && manual[0] != nil {
		p := *manual[0]
		if p.id() != id || p.RepositoryID != repoID || p.Scope.ForgeEndpoint != forge {
			return registrationOriginRecord{}, ErrJournal
		}
		return m.readManualRepositoryLink(ctx, tx, p)
	}
	return m.readConfirmedPreactivationOrigin(ctx, tx, id, repoID, forge)
}

// repositoryReviewAuditBound refuses incomplete scans for either observation.
func repositoryReviewAuditBound(ctx context.Context, tx *sql.Tx) error {
	// audit.request_id is not indexed on existing schema. Bound the complete
	// audit scan instead of truncating away unresolved/contradictory history.
	var auditTooLarge bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT sequence FROM audit ORDER BY sequence LIMIT 1 OFFSET ?)`,
		repositoryPreactivationAuditLimit).Scan(&auditTooLarge); err != nil || auditTooLarge {
		return ErrJournal
	}
	return nil
}

// readConfirmedPreactivationOrigin never looks up a repository by name or a
// current GARM result. Callers must also check the current unresolved barrier.
func (m *Manager) readConfirmedPreactivationOrigin(ctx context.Context, tx *sql.Tx, id, repoID, forgeEndpoint string) (registrationOriginRecord, error) {
	var desired, result []byte
	var hash string
	err := tx.QueryRowContext(ctx, `SELECT CASE WHEN length(desired_json)<=4096 THEN desired_json END,
 CASE WHEN length(result_json)<=4096 THEN result_json END, request_hash
 FROM intents WHERE request_id=? AND state='confirmed' AND kind='repository' AND role='management' AND target=request_id`,
		id).Scan(&desired, &result, &hash)
	var plan registrationOriginIntent
	if err != nil || json.Unmarshal(desired, &plan) != nil || plan.Protocol != registrationOriginProtocol ||
		!plan.Scope.valid() || plan.Scope.key() != id || !bytes.Equal(encoded(plan), desired) ||
		plan.Scope.ForgeEndpoint != forgeEndpoint || plan.Scope.Management != m.remote.ManagementIdentity() || plan.Scope.Journal != m.journal.Lineage() {
		return registrationOriginRecord{}, ErrJournal
	}
	wantHash, err := requestHash(id, id, plan.Scope.Recipe, "repository", registrationOriginReason, plan)
	if err != nil || wantHash != hash {
		return registrationOriginRecord{}, ErrJournal
	}
	original, err := historicalRegistrationOriginRead(ctx, tx, registrationOriginRecord{Protocol: plan.Protocol, RequestID: id, Scope: plan.Scope}, hash, result)
	if err != nil || original.AcknowledgedGARMUUID != repoID {
		return registrationOriginRecord{}, ErrJournal
	}
	return original, nil
}
