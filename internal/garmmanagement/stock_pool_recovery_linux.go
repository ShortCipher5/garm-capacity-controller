package garmmanagement

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

const stockOnboardingValidatedACK = "stock_repository_disabled_pool_ack_validated"

// Recover only the terminal unknown outcome of this stock onboarding intent.
// A pending actor may still be doing IO, so even a validated ACK in a pending
// row is not eligible. A legacy or malformed ACK has no matching audit marker.
// Neither the UUID nor authority comes from the browser, a list, or a generic
// update. This does not contact a write endpoint.
func (m *Manager) recoverStockOnboardingPool(ctx context.Context, scoped *garmapi.ManagementClient, w *StockRepositoryWriter, enrolled RepositoryEnrollment, before string) (bool, error) {
	id := stagedRepositoryPoolKey(enrolled)
	repo := enrolled.RepositoryID
	spec := w.pool.Spec
	want := disabledPoolIntent{"create_disabled_pool", garmapi.StockDisabledPoolProtocol, spec}
	hash, err := requestHash(id, repo, before, "repository", stockPoolStageReason, want)
	if err != nil {
		return false, err
	}
	desired := encoded(want)
	var state string
	var raw []byte
	var matching int
	const exact = "request_id=? AND request_hash=? AND kind='repository' AND target=? AND expected=? AND reason=? AND role='management' AND desired_json=? AND dispatch_json IS NULL"
	const evidence = "(SELECT count(*) FROM audit WHERE audit.request_id=intents.request_id AND kind=? AND observation_json=intents.result_json)"
	err = m.journal.db.QueryRowContext(ctx, "SELECT state,result_json,CASE WHEN "+exact+" THEN "+evidence+" ELSE 0 END FROM intents WHERE request_id=?",
		id, hash, repo, before, stockPoolStageReason, desired, stockOnboardingValidatedACK, id).Scan(&state, &raw, &matching)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, ErrJournal
	case state == "pending":
		return false, ErrBlocked
	case state != "unknown":
		return false, nil
	case matching != 1:
		return false, ErrBlocked
	}
	var rec StagedPool
	if json.Unmarshal(raw, &rec) != nil || !stockExactUUID(rec.PoolID) {
		return false, ErrJournal
	}
	expected := StagedPool{Protocol: garmapi.StockDisabledPoolProtocol, ProviderName: spec.ProviderName, ManagementIdentity: m.remote.ManagementIdentity(),
		JournalLineage: m.journal.Lineage(), RequestID: id, RepositoryID: repo, PoolID: rec.PoolID, SpecFingerprint: garmapi.DisabledPoolSpecFingerprint(spec), RouteRequired: true}
	if rec != expected || !bytes.Equal(encoded(expected), raw) {
		return false, ErrJournal
	}
	observed, err := scoped.ObserveDisabledRepoPool(ctx, repo, rec.PoolID, spec)
	if err != nil || observed.ForgeEndpointName != w.recipe.EndpointName || !validJournalLineage(observed.Pool.Fingerprint) || observed.ObservedAt.IsZero() {
		return false, ErrStagedPoolObservation
	}
	// Bracket GARM readback with fresh GitHub identity observations before any
	// journal settlement. The underlying disabled observation cannot enable it.
	if err = w.check(ctx, enrolled.Plan); err != nil {
		return false, err
	}
	rec.DisabledReadback = true
	rec.Generation = observed.Pool.Generation
	rec.PoolFingerprint = observed.Pool.Fingerprint
	record := encoded(rec)
	err = m.journal.transaction(ctx, func(tx *sql.Tx) error {
		// The open handle and initial binding were checked before network IO.
		// Recheck the live journal under the same lock as settlement; a later
		// read rejecting drift would otherwise leave a cleared write hold.
		var lineage, identity string
		if tx.QueryRow("SELECT lineage FROM journal_identity WHERE id=1").Scan(&lineage) != nil || lineage != rec.JournalLineage ||
			tx.QueryRow("SELECT identity FROM binding WHERE id=1").Scan(&identity) != nil || identity != rec.ManagementIdentity {
			return ErrJournal
		}
		result, e := tx.Exec("UPDATE intents SET state='confirmed',result_json=?,updated_at=? WHERE "+exact+" AND state='unknown' AND result_json=? AND "+evidence+"=1",
			record, timestamp(), id, hash, repo, before, stockPoolStageReason, desired, raw, stockOnboardingValidatedACK)
		if e != nil {
			return ErrJournal
		}
		n, e := result.RowsAffected()
		if e != nil || n != 1 {
			return ErrBlocked
		}
		return audit(tx, id, "stock_repository_disabled_pool_ack_recovered", record)
	})
	return err == nil, err
}
