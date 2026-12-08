package garmmanagement

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
)

// Only the read half of the existing independently qualified origin-writer
// contract is needed. Recovery never receives or invokes its creation method.
// A qualified transport must independently stop at its actual dispatch when
// the inherited request context or the verified read role is no longer valid.
type registrationOriginReadback interface {
	qualifiedScope() (registrationOriginScope, bool)
	readExact(context.Context, string) (registrationOriginRow, error)
}

const registrationOriginRecoveryAuditLimit = 4096

type registrationOriginRecovery struct {
	record registrationOriginRecord
	hash   string
	state  string
}

// recoverAcknowledgedRepositoryRegistration is used only by the explicitly
// enabled, operator-authorized fixed-scope recovery adapter and fixtures.
// It can finish only an already durably acknowledged registration by verifying
// the same original UUID through the independently qualified exact read path.
// It cannot restore a lost original ACK, create, match by name, or activate.
func (m *Manager) recoverAcknowledgedRepositoryRegistration(ctx context.Context, scope registrationOriginScope, github *demandobserver.RepositoryIdentityReader, readback registrationOriginReadback, pinnedGARMUUID ...string) (registrationOriginRecord, error) {
	var none registrationOriginRecord
	if m == nil || ctx == nil || ctx.Err() != nil || !scope.valid() || m.journal == nil || m.remote == nil || readback == nil ||
		len(pinnedGARMUUID) > 1 || (len(pinnedGARMUUID) == 1 && !originUUID(pinnedGARMUUID[0])) ||
		scope.Management != m.remote.ManagementIdentity() || scope.Journal != m.journal.Lineage() ||
		!github.MatchesSourcePin(scope.GitHubSource, scope.GitHubHost, scope.Owner, scope.Name, scope.GitHubID) {
		return none, errRegistrationOriginUnavailable
	}
	started := time.Now()
	budget := 5 * time.Second
	if deadline, ok := ctx.Deadline(); ok && deadline.Sub(started) < budget {
		budget = deadline.Sub(started)
	}
	if budget <= 0 {
		return none, errRegistrationOriginUnavailable
	}
	until := started.Add(budget)
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	identityCurrent := func() bool {
		return ctx.Err() == nil && time.Now().Before(until) && m.journal.overviewReadPathMatches()
	}
	qualified := func() bool {
		if !identityCurrent() {
			return false
		}
		configured, ok := readback.qualifiedScope()
		return ok && configured == scope && identityCurrent()
	}
	if !qualified() {
		return none, errRegistrationOriginUnavailable
	}
	if err := m.enter(ctx); err != nil {
		return none, err
	}
	defer m.leave()
	// Start with a query-only snapshot and no read/write SQLite transaction.
	db, err := m.journal.openOverviewRead()
	if err != nil {
		return none, ErrBlocked
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return none, ErrBlocked
	}
	defer tx.Rollback()
	original, err := m.acknowledgedRegistrationIn(ctx, tx, scope)
	if err != nil || tx.Commit() != nil || !qualified() ||
		(len(pinnedGARMUUID) == 1 && original.record.AcknowledgedGARMUUID != pinnedGARMUUID[0]) {
		return none, ErrBlocked
	}
	// A local response lost after confirmation must not reissue any request.
	if original.state == "confirmed" {
		return original.record, nil
	}
	first, err := github.ReviewBeforeSource(ctx, qualified)
	if err != nil || !scope.sameGitHub(first) || !qualified() {
		return none, ErrBlocked
	}
	var row registrationOriginRow
	if reader, ok := readback.(interface {
		readExactBeforeSource(context.Context, string, func() bool) (registrationOriginRow, error)
	}); ok {
		row, err = reader.readExactBeforeSource(ctx, original.record.AcknowledgedGARMUUID, qualified)
	} else {
		row, err = readback.readExact(ctx, original.record.AcknowledgedGARMUUID)
	}
	if err != nil || row.UUID != original.record.AcknowledgedGARMUUID || !row.matches(scope) || !qualified() {
		return none, ErrBlocked
	}
	last, err := github.ReviewBeforeSource(ctx, qualified)
	if err != nil || !scope.sameGitHub(last) || last.ObservedAt.Before(first.ObservedAt) || !qualified() {
		return none, ErrBlocked
	}
	out := original.record
	out.MatchingReadbackObserved = true
	err = m.journal.transaction(ctx, func(tx *sql.Tx) error {
		// Recheck the complete exact pending history, state, and path while
		// journaling the recovered readback. Never require a stock write.
		got, err := m.acknowledgedRegistrationIn(ctx, tx, scope)
		if err != nil || got != original || !qualified() || !scope.sameGitHub(first) || !scope.sameGitHub(last) {
			return ErrBlocked
		}
		res, err := tx.ExecContext(ctx, `UPDATE intents SET state='confirmed',result_json=?,updated_at=?
WHERE request_id=? AND state=? AND request_hash=? AND result_json=?`,
			encoded(out), timestamp(), out.RequestID, original.state, original.hash, encoded(original.record))
		if err != nil {
			return ErrJournal
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrJournal
		}
		if err := audit(tx, out.RequestID, "confirmed", encoded(out)); err != nil || !qualified() {
			return ErrJournal
		}
		return nil
	})
	if err != nil || !qualified() {
		return none, ErrBlocked
	}
	return out, nil
}

func (m *Manager) acknowledgedRegistrationIn(ctx context.Context, tx *sql.Tx, scope registrationOriginScope) (registrationOriginRecovery, error) {
	var none registrationOriginRecovery
	if !m.registrationOriginJournalIs(ctx, scope, tx) {
		return none, ErrJournal
	}
	id := scope.key()
	plan := registrationOriginIntent{registrationOriginProtocol, scope}
	hash, err := requestHash(id, id, scope.Recipe, "repository", registrationOriginReason, plan)
	if err != nil {
		return none, err
	}
	var state string
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT state, CASE WHEN length(result_json)<=4096 THEN result_json END FROM intents
 WHERE request_id=? AND request_hash=? AND kind='repository' AND role='management' AND target=request_id
 AND reason=? AND expected=? AND before_json=? AND desired_json=? AND dispatch_json IS NULL`,
		id, hash, registrationOriginReason, scope.Recipe, encoded(struct{}{}), encoded(plan)).Scan(&state, &raw)
	var got registrationOriginRecord
	if err != nil || json.Unmarshal(raw, &got) != nil || !bytes.Equal(encoded(got), raw) || !originUUID(got.AcknowledgedGARMUUID) {
		return none, ErrJournal
	}
	// Refuse incomplete history instead of treating a bounded tail as
	// exact. For unresolved records reserve a row for the confirmation.
	limit := registrationOriginRecoveryAuditLimit
	if state != "confirmed" {
		limit--
	}
	var exceedsAuditLimit bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT sequence FROM audit ORDER BY sequence LIMIT 1 OFFSET ?)`,
		limit).Scan(&exceedsAuditLimit); err != nil || exceedsAuditLimit {
		return none, ErrJournal
	}
	expected := registrationOriginRecord{Protocol: plan.Protocol, RequestID: id, Scope: scope, AcknowledgedGARMUUID: got.AcknowledgedGARMUUID}
	if state == "confirmed" {
		record, err := historicalRegistrationOriginRead(ctx, tx, expected, hash, raw)
		if err != nil {
			return none, ErrJournal
		}
		return registrationOriginRecovery{record, hash, state}, nil
	}
	if (state != "pending" && state != "unknown") || got != expected {
		return none, ErrJournal
	}
	wantEvents := 2
	if state == "unknown" {
		wantEvents = 3
	}
	var original bool
	err = tx.QueryRowContext(ctx, `WITH events AS MATERIALIZED (
 SELECT sequence,kind,CASE WHEN length(observation_json)<=4096 THEN observation_json END AS observation_json,
 observation_json IS NULL AS no_observation FROM audit WHERE request_id=?
 )
 SELECT EXISTS (
 SELECT 1 FROM events first JOIN events ack ON ack.kind=? AND ack.observation_json=?
 LEFT JOIN events result ON result.kind='unknown' AND result.observation_json=?
 WHERE first.kind='intent_committed' AND first.no_observation AND ack.sequence>first.sequence
 AND (SELECT count(*) FROM events)=?
 AND ((? AND result.sequence>ack.sequence) OR (NOT ? AND result.sequence IS NULL))
 )`, id, registrationOriginAckEvent, raw, raw, wantEvents, state == "unknown", state == "unknown").Scan(&original)
	if err != nil || !original {
		return none, ErrJournal
	}
	return registrationOriginRecovery{got, hash, state}, nil
}
