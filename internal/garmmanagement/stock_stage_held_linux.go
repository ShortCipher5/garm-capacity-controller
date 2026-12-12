package garmmanagement

import (
	"context"
	"database/sql"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// StockStageHeldObservation is a current read of an original acknowledged UUID.
// The native CREATE remains pending or unknown. This type cannot be used as a
// confirmed stage receipt or authorize an inactive policy link.
type StockStageHeldObservation struct {
	RequestID, RepositoryID, PoolID, ProviderName string
	ObservedAt                                    time.Time
}

// ObserveUnconfirmed follows only a validated, durably captured native POST
// response. No request identifier or pool UUID is accepted from the browser.
// All source calls are reads. The management journal remains unchanged.
func (s *ReviewedTier2StockStager) ObserveUnconfirmed(ctx context.Context) (StockStageHeldObservation, error) {
	var none StockStageHeldObservation
	if s == nil || ctx == nil || ctx.Err() != nil {
		return none, ErrTier2StockStageUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	current := func() bool { return ctx.Err() == nil && s.reader.journal.overviewReadPathMatches() }
	if !current() {
		return none, ErrTier2StockStageUnavailable
	}
	db, err := s.reader.journal.openOverviewRead()
	if err != nil {
		return none, ErrTier2StockStageUnavailable
	}
	defer db.Close()
	origin, post, err := s.readHeldOriginal(ctx, db)
	if err != nil || !current() || !s.github.MatchesSourcePin(origin.Scope.GitHubSource, origin.Scope.GitHubHost, origin.Scope.Owner, origin.Scope.Name, origin.Scope.GitHubID) {
		return none, ErrTier2StockStageUnavailable
	}
	first, err := s.github.ReviewBeforeSource(ctx, current)
	if err != nil || !origin.Scope.sameGitHub(first) || !s.stockOriginal(ctx, origin) || !current() {
		return none, ErrTier2StockStageUnavailable
	}
	reader := s.reader.remote.(*garmapi.ManagementClient)
	observed, err := reader.ObserveDisabledRepoPoolBeforeSource(ctx, post.stage.RepositoryID, post.stage.PoolID, s.scope.Spec, current)
	p := observed.Pool
	if err != nil || !current() || observed.ObservedAt.Before(first.ObservedAt) || observed.ForgeEndpointName != s.scope.ForgeEndpoint ||
		p.ID != post.stage.PoolID || p.RepositoryID != post.stage.RepositoryID || p.ProviderName != post.stage.ProviderName || p.Enabled || p.MinIdleRunners != 0 {
		return none, ErrTier2StockStageUnavailable
	}
	last, err := s.github.ReviewBeforeSource(ctx, current)
	if err != nil || !origin.Scope.sameGitHub(last) || last.ObservedAt.Before(observed.ObservedAt) {
		return none, ErrTier2StockStageUnavailable
	}
	again, same, err := s.readHeldOriginal(ctx, db)
	if err != nil || same != post || again != origin || !current() {
		return none, ErrTier2StockStageUnavailable
	}
	return StockStageHeldObservation{RequestID: post.stage.RequestID, RepositoryID: p.RepositoryID, PoolID: p.ID, ProviderName: p.ProviderName, ObservedAt: observed.ObservedAt}, nil
}

func (s *ReviewedTier2StockStager) readHeldOriginal(ctx context.Context, db *sql.DB) (registrationOriginRecord, originalPoolPost, error) {
	var origin registrationOriginRecord
	var post originalPoolPost
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return origin, post, err
	}
	defer tx.Rollback()
	trace := s.reader.inspectPendingPoolTx(ctx, tx, s.stageID, s.scope.RepositoryID, &post)
	if trace != DisabledPoolCreateTracePostValidated || post.reason != s.stageReason() ||
		post.poolRecipeID != s.scope.PoolRecipeID || post.hostID != s.scope.HostID || post.stage.SpecFingerprint != garmapi.DisabledPoolSpecFingerprint(s.scope.Spec) {
		return origin, post, ErrTier2StockStageUnavailable
	}
	origin, err = s.reader.readStockStageRegistration(ctx, tx, s.scope.OriginRequestID, s.scope.RepositoryID, s.scope.ForgeEndpoint, s.manualPlan())
	if err != nil {
		return origin, post, err
	}
	// An acknowledged UUID must belong to exactly one native stage, and
	// that stage must follow confirmation of the configured registration.
	var unique, ordered bool
	err = tx.QueryRowContext(ctx, `SELECT
	 (SELECT count(*)=1 FROM audit WHERE kind=? AND json_extract(CAST(observation_json AS TEXT),'$.pool_id')=?),
	 EXISTS(SELECT 1 FROM intents original
	    JOIN audit registered ON registered.request_id=original.request_id AND registered.kind='confirmed' AND registered.observation_json=original.result_json
	    JOIN audit created ON created.request_id=? AND created.kind='intent_committed' AND created.sequence>registered.sequence
	    WHERE original.request_id=?)`, disabledPoolCreateCaptureEvent, post.stage.PoolID, s.stageID, s.scope.OriginRequestID).Scan(&unique, &ordered)
	if err != nil || !unique || !ordered || tx.Commit() != nil {
		return origin, post, ErrTier2StockStageUnavailable
	}
	return origin, post, nil
}
