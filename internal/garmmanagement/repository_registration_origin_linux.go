package garmmanagement

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

const (
	registrationOriginProtocol = "stock-repository-registration-origin/v1"
	registrationOriginReason   = "register exactly reviewed stock repository origin"
	registrationOriginAckEvent = "repository_registration_origin_acknowledged"
)

var errRegistrationOriginUnavailable = errors.New("exact repository registration writer or identity unavailable")

// registrationOriginScope is entirely local operator-reviewed configuration.
// These fields are not derived from a stock row or from browser input.
type registrationOriginScope struct {
	Management, Journal, Recipe, GitHubSource string
	Controller, CredentialName, ForgeEndpoint string
	CredentialID                              uint64
	GitHubID, GitHubOwnerID                   int64
	GitHubHost, Owner, Name                   string
}

func originUUID(id string) bool {
	return validUUID(id) && id != "00000000-0000-0000-0000-000000000000"
}
func originText(s string, limit int) bool {
	return s != "" && len(s) <= limit && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0 && !strings.ContainsAny(s, "/\\?#")
}
func (s registrationOriginScope) valid() bool {
	return validJournalLineage(s.Management) && validJournalLineage(s.Journal) && validJournalLineage(s.Recipe) &&
		validJournalLineage(s.GitHubSource) && originUUID(s.Controller) &&
		originText(s.CredentialName, 128) && originText(s.ForgeEndpoint, 128) &&
		s.CredentialID > 0 && s.CredentialID < 1<<53 && s.GitHubID > 0 && s.GitHubOwnerID > 0 &&
		originText(s.GitHubHost, 253) && originText(s.Owner, 100) && originText(s.Name, 100)
}
func (s registrationOriginScope) key() string {
	// Do not include a mutable name, recipe, credential or journal generation
	// in the key. They belong to its canonical payload, so drift conflicts.
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%d", registrationOriginProtocol, s.Management, s.GitHubHost, s.GitHubID)))
	sum[6], sum[8] = (sum[6]&0x0f)|0x80, (sum[8]&0x3f)|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}
func (s registrationOriginScope) sameGitHub(v demandrepair.RepositoryIdentity) bool {
	now := time.Now()
	return v.ID == s.GitHubID && v.OwnerID == s.GitHubOwnerID && v.SourceID == s.GitHubSource &&
		v.Host == s.GitHubHost && v.Owner == s.Owner && v.Name == s.Name &&
		!v.ObservedAt.IsZero() && !v.ObservedAt.After(now) && now.Sub(v.ObservedAt) <= 5*time.Second
}

// registrationOriginRow is a minimal normalized GARM observation; it cannot
// contain a claimed GitHub ID. Existing repository APIs do not provide one.
type registrationOriginRow struct {
	UUID, Controller, CredentialName, ForgeEndpoint, Owner, Name string
	CredentialID                                                 uint64
}

func (r registrationOriginRow) matches(s registrationOriginScope) bool {
	return originUUID(r.UUID) && r.Controller == s.Controller && r.CredentialName == s.CredentialName &&
		r.ForgeEndpoint == s.ForgeEndpoint && r.Owner == s.Owner && r.Name == s.Name && r.CredentialID == s.CredentialID
}

// registrationOriginWriter is a package-private, dedicated authority seam.
// qualifiedScope must be a local check of an independently qualified writer,
// not a network probe or a configuration acknowledgement. createOnce must
// enforce that qualification continuously through its actual dispatch and may
// return a row only from the validated response to the original request;
// readExact must perform its independent UUID-specific read. No production
// implementation exists. The sole implementation in this patch is a fixture.
type registrationOriginWriter interface {
	qualifiedScope() (registrationOriginScope, bool)
	createOnce(context.Context) (registrationOriginRow, error)
	readExact(context.Context, string) (registrationOriginRow, error)
}

type registrationOriginIntent struct {
	Protocol string                  `json:"protocol"`
	Scope    registrationOriginScope `json:"scope"`
}

// The reserved protocol and synthetic target are not legacy settings data.
// Never classify a normal settings intent using its operator-supplied reason.
func isRegistrationOriginIntent(i Intent) bool {
	var plan registrationOriginIntent
	if json.Unmarshal(i.Desired, &plan) == nil && plan.Protocol == registrationOriginProtocol {
		return true
	}
	return i.Kind == "repository" && i.Target == i.RequestID && bytes.Equal(i.Before, encoded(struct{}{}))
}

// registrationOriginRecord only correlates a historical acknowledgement to
// the precommitted intended identity. It cannot authorize placement/activation
// or assert that stock GARM continues to bind an immutable GitHub ID.
type registrationOriginRecord struct {
	Protocol                 string                  `json:"protocol"`
	RequestID                string                  `json:"request_id"`
	Scope                    registrationOriginScope `json:"scope"`
	AcknowledgedGARMUUID     string                  `json:"acknowledged_garm_uuid,omitempty"`
	VerifiedManualGARMUUID   string                  `json:"verified_manual_garm_uuid,omitempty"`
	MatchingReadbackObserved bool                    `json:"matching_readback_observed"`
}

// registerRepositoryOrigin is deliberately not attached to any runtime,
// browser, CLI or stock HTTP path. The normal manager's remote is never used
// to dispatch this operation or to find a row by name.
func (m *Manager) registerRepositoryOrigin(ctx context.Context, scope registrationOriginScope, github *demandobserver.RepositoryIdentityReader, writer registrationOriginWriter) (registrationOriginRecord, error) {
	empty := registrationOriginRecord{}
	if m == nil || ctx == nil || ctx.Err() != nil || m.journal == nil || m.remote == nil || github == nil || writer == nil || !scope.valid() ||
		m.journal.Lineage() != scope.Journal || m.remote.ManagementIdentity() != scope.Management {
		return empty, errRegistrationOriginUnavailable
	}
	qualified := func() bool {
		granted, ok := writer.qualifiedScope()
		return ok && granted == scope
	}
	if !qualified() {
		return empty, errRegistrationOriginUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	if err := m.enter(ctx); err != nil {
		return empty, err
	}
	defer m.leave()
	if !m.registrationOriginJournalIs(ctx, scope, m.journal.db) {
		return empty, ErrJournal
	}
	id := scope.key()
	plan := registrationOriginIntent{registrationOriginProtocol, scope}
	hash, err := requestHash(id, id, scope.Recipe, "repository", registrationOriginReason, plan)
	if err != nil {
		return empty, err
	}
	record := registrationOriginRecord{Protocol: registrationOriginProtocol, RequestID: id, Scope: scope}
	if raw, exists, err := m.journal.replay(ctx, id, hash); err != nil {
		return empty, err
	} else if exists {
		return m.historicalRegistrationOrigin(ctx, record, hash, raw)
	}
	if !reviewRegistrationOrigin(ctx, github, scope) {
		return empty, errRegistrationOriginUnavailable
	}
	intent := Intent{RequestID: id, Kind: "repository", Target: id, Reason: registrationOriginReason, Before: encoded(struct{}{}), Desired: encoded(plan)}
	if found, err := m.journal.begin(ctx, intent, hash, scope.Recipe); err != nil {
		return empty, err
	} else if found != nil {
		return m.historicalRegistrationOrigin(ctx, record, hash, found)
	}
	finish := func(old, next []byte, state, event string) error {
		persist, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		return m.transitionRegistrationOrigin(persist, record, hash, old, next, state, event)
	}
	// Refresh the original immutable identity after the durable intent and
	// immediately before any write call. A definitely uncalled writer can be
	// recorded as rejected, but this slice does not automatically retry it.
	// A crash before that rejection remains pending and cannot be guessed.
	if !qualified() || !m.registrationOriginJournalIs(ctx, scope, m.journal.db) ||
		!reviewRegistrationOrigin(ctx, github, scope) || !qualified() || ctx.Err() != nil {
		if finish(nil, encoded(record), "rejected", "rejected") != nil {
			return empty, ErrOutcomeUnknown
		}
		return empty, errRegistrationOriginUnavailable
	}
	row, err := writer.createOnce(ctx)
	if err != nil || !row.matches(scope) {
		_ = finish(nil, encoded(record), "unknown", "unknown")
		return empty, ErrOutcomeUnknown
	}

	out := record
	out.AcknowledgedGARMUUID = row.UUID
	ack := encoded(out)
	if finish(nil, ack, "pending", registrationOriginAckEvent) != nil {
		return empty, ErrOutcomeUnknown
	}
	if ctx.Err() != nil || !qualified() {
		_ = finish(ack, ack, "unknown", "unknown")
		return empty, ErrOutcomeUnknown
	}
	readback, err := writer.readExact(ctx, row.UUID)
	if err != nil || readback != row || !qualified() || !reviewRegistrationOrigin(ctx, github, scope) || !qualified() || ctx.Err() != nil {
		_ = finish(ack, ack, "unknown", "unknown")
		return empty, ErrOutcomeUnknown
	}
	out.MatchingReadbackObserved = true
	if finish(ack, encoded(out), "confirmed", "confirmed") != nil {
		return empty, ErrOutcomeUnknown
	}
	return out, nil
}

func reviewRegistrationOrigin(ctx context.Context, github *demandobserver.RepositoryIdentityReader, scope registrationOriginScope) bool {
	got, err := github.Review(ctx)
	return err == nil && ctx.Err() == nil && scope.sameGitHub(got)
}

type registrationOriginReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (m *Manager) registrationOriginJournalIs(ctx context.Context, scope registrationOriginScope, q registrationOriginReader) bool {
	var identity, lineage string
	return q.QueryRowContext(ctx, "SELECT b.identity,j.lineage FROM binding b JOIN journal_identity j ON j.id=1 WHERE b.id=1").Scan(&identity, &lineage) == nil &&
		identity == scope.Management && lineage == scope.Journal
}
func (m *Manager) transitionRegistrationOrigin(ctx context.Context, record registrationOriginRecord, hash string, old, next []byte, state, event string) error {
	return m.journal.transaction(ctx, func(tx *sql.Tx) error {
		if !m.registrationOriginJournalIs(ctx, record.Scope, tx) {
			return ErrJournal
		}
		result, err := tx.ExecContext(ctx, `UPDATE intents SET state=?,result_json=?,updated_at=?
WHERE request_id=? AND request_hash=? AND kind='repository' AND role='management'
AND target=request_id AND reason=? AND expected=? AND before_json=? AND desired_json=?
AND dispatch_json IS NULL AND state='pending' AND result_json IS ?`,
			state, next, timestamp(), record.RequestID, hash, registrationOriginReason, record.Scope.Recipe,
			encoded(struct{}{}), encoded(registrationOriginIntent{registrationOriginProtocol, record.Scope}), old)
		if err != nil {
			return ErrJournal
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return ErrJournal
		}
		return audit(tx, record.RequestID, event, next)
	})
}
func (m *Manager) historicalRegistrationOrigin(ctx context.Context, want registrationOriginRecord, hash string, raw []byte) (registrationOriginRecord, error) {
	return historicalRegistrationOriginRead(ctx, m.journal.db, want, hash, raw)
}

func historicalRegistrationOriginRead(ctx context.Context, q registrationOriginReader, want registrationOriginRecord, hash string, raw []byte) (registrationOriginRecord, error) {
	empty := registrationOriginRecord{}
	var got registrationOriginRecord
	if json.Unmarshal(raw, &got) != nil || !bytes.Equal(encoded(got), raw) || !originUUID(got.AcknowledgedGARMUUID) {
		return empty, ErrJournal
	}
	want.AcknowledgedGARMUUID = got.AcknowledgedGARMUUID
	want.MatchingReadbackObserved = true
	if got != want {
		return empty, ErrJournal
	}
	ack := want
	ack.MatchingReadbackObserved = false
	var proven bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM intents i JOIN binding b ON b.id=1 JOIN journal_identity j ON j.id=1
 JOIN audit first ON first.request_id=i.request_id AND first.kind='intent_committed' AND first.observation_json IS NULL
 JOIN audit ack ON ack.request_id=i.request_id AND ack.kind=? AND ack.observation_json=?
 JOIN audit final ON final.request_id=i.request_id AND final.kind='confirmed' AND final.observation_json=i.result_json
 WHERE i.request_id=? AND i.request_hash=? AND i.kind='repository' AND i.role='management'
 AND i.target=i.request_id AND i.reason=? AND i.expected=? AND i.before_json=? AND i.desired_json=?
 AND i.dispatch_json IS NULL AND i.state='confirmed' AND i.result_json=? AND b.identity=? AND j.lineage=?
 AND first.sequence<ack.sequence AND ack.sequence<final.sequence
 AND (SELECT count(*) FROM audit a WHERE a.request_id=i.request_id AND a.kind='intent_committed')=1
 AND (SELECT count(*) FROM audit a WHERE a.request_id=i.request_id AND a.kind=ack.kind)=1
 AND (SELECT count(*) FROM audit a WHERE a.request_id=i.request_id AND a.kind='confirmed')=1
)`, registrationOriginAckEvent, encoded(ack), got.RequestID, hash,
		registrationOriginReason, got.Scope.Recipe, encoded(struct{}{}),
		encoded(registrationOriginIntent{registrationOriginProtocol, got.Scope}), raw, got.Scope.Management, got.Scope.Journal).Scan(&proven)
	if err != nil || !proven {
		return empty, ErrJournal
	}
	return got, nil
}
