package garmmanagement

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"os"
	"time"
)

const (
	registrationOriginMissingAck = "recent_history_ack_not_recorded"
	registrationOriginNeedsProof = "recent_history_ack_readback_unconfirmed"
	registrationOriginUnverified = "recent_history_unverified"
)

// OverviewRegistrationOriginRecovery is for the authorized settings overview
// only, outside the manager's writer gate. Generic Status, recognition and
// resolution never initiate it. It describes only the newest bounded audit
// entries and never asserts complete history or a remote outcome. The matching
// pending row, frozen lineage and recent events are checked in one local read;
// unavailable or inconsistent evidence is reported as unverified.
func (m *Manager) OverviewRegistrationOriginRecovery(ctx context.Context, i Intent) string {
	if !isRegistrationOriginIntent(i) {
		return ""
	}
	unverified := registrationOriginUnverified
	if m == nil || m.journal == nil || ctx == nil || ctx.Err() != nil {
		return unverified
	}
	var plan registrationOriginIntent
	if len(i.Desired) > 4096 || json.Unmarshal(i.Desired, &plan) != nil ||
		plan.Protocol != registrationOriginProtocol || !plan.Scope.valid() ||
		i.RequestID != plan.Scope.key() || i.Target != i.RequestID ||
		i.Kind != "repository" || i.Reason != registrationOriginReason ||
		!bytes.Equal(i.Before, encoded(struct{}{})) || i.Dispatch != nil ||
		!bytes.Equal(i.Desired, encoded(plan)) ||
		plan.Scope.Journal != m.journal.Lineage() ||
		(i.State != "pending" && i.State != "unknown") {
		return unverified
	}
	hash, err := requestHash(i.RequestID, i.Target, plan.Scope.Recipe, i.Kind, i.Reason, plan)
	if err != nil {
		return unverified
	}
	hasAck := false
	if len(i.Result) == 0 {
		if i.Result != nil || i.State != "pending" {
			return unverified
		}
	} else {
		var record registrationOriginRecord
		if len(i.Result) > 4096 || json.Unmarshal(i.Result, &record) != nil ||
			!bytes.Equal(i.Result, encoded(record)) || record.Protocol != plan.Protocol ||
			record.RequestID != i.RequestID || record.Scope != plan.Scope || record.MatchingReadbackObserved {
			return unverified
		}
		hasAck = originUUID(record.AcknowledgedGARMUUID)
		if !hasAck && (record.AcknowledgedGARMUUID != "" || i.State == "pending") {
			return unverified
		}
	}
	unknown := i.State == "unknown"
	n := 1
	if hasAck {
		n++
	}
	if unknown {
		n++
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	db, err := m.journal.openOverviewRead()
	if err != nil {
		return unverified
	}
	defer db.Close()
	var matches bool
	// Bound physical work to a fixed reverse-primary-key tail BEFORE
	// matching the request. LIMIT on the unindexed request ID alone would
	// scan the whole audit table for an unresolved request with few events.
	err = db.QueryRowContext(ctx, `WITH tail AS MATERIALIZED (
 SELECT sequence,request_id,kind,observation_json FROM audit ORDER BY sequence DESC LIMIT 64
), events AS MATERIALIZED (
 SELECT sequence,kind,observation_json FROM tail WHERE request_id=?
)
SELECT EXISTS(
 SELECT 1 FROM intents i JOIN binding b ON b.id=1 JOIN journal_identity j ON j.id=1
 JOIN events initial ON initial.kind='intent_committed' AND initial.observation_json IS NULL
 LEFT JOIN events a ON a.kind=? AND a.observation_json=i.result_json
 LEFT JOIN events u ON u.kind='unknown' AND u.observation_json=i.result_json
 WHERE i.request_id=? AND i.sequence=? AND i.request_hash=? AND i.kind='repository' AND i.role='management'
 AND i.target=i.request_id AND i.reason=? AND i.expected=? AND i.before_json=? AND i.desired_json=?
 AND i.dispatch_json IS NULL AND i.state=? AND i.updated_at=? AND i.result_json IS ? AND b.identity=? AND j.lineage=?
 AND (SELECT count(*) FROM events)=?
 AND ((? AND a.sequence>initial.sequence) OR (NOT ? AND a.sequence IS NULL))
 AND ((? AND u.sequence>COALESCE(a.sequence,initial.sequence)) OR (NOT ? AND u.sequence IS NULL))
)`, i.RequestID, registrationOriginAckEvent, i.RequestID, i.Sequence, hash,
		i.Reason, plan.Scope.Recipe, []byte(i.Before), []byte(i.Desired),
		i.State, i.UpdatedAt, []byte(i.Result), plan.Scope.Management, plan.Scope.Journal, n,
		hasAck, hasAck, unknown, unknown).Scan(&matches)
	// Reject ordinary path replacement noticed during or after the SQLite
	// read. This bracket cannot detect replacement followed by restoration.
	if err != nil || !matches || !m.journal.overviewReadPathMatches() {
		return unverified
	}
	if hasAck {
		return registrationOriginNeedsProof
	}
	return registrationOriginMissingAck
}

// Avoid the normal journal connection and its immediate transaction and
// five-second busy policy. This optional diagnostic never waits for SQLite
// busy locks, cannot request a write transaction, and refuses replaced files.
func (j *Journal) openOverviewRead() (*sql.DB, error) {
	if !j.overviewReadPathMatches() {
		return nil, ErrJournal
	}
	location := url.URL{Scheme: "file", Path: j.path, RawQuery: "mode=ro&_query_only=1&_busy_timeout=0"}
	db, err := sql.Open("sqlite3", location.String())
	if err != nil {
		return nil, ErrJournal
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func (j *Journal) overviewReadPathMatches() bool {
	if j.path == "" || j.file == nil {
		return false
	}
	info, err := os.Lstat(j.path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 && os.SameFile(j.file, info)
}
