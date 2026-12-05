// Package pressurehold stores advisory hold transitions. It is not a scheduler,
// evidence verifier, operator authentication layer, or production store setup.
package pressurehold

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"
)

var (
	ErrInvalid       = errors.New("invalid pressure hold transition")
	ErrConflict      = errors.New("pressure hold revision or state changed")
	ErrUninitialized = errors.New("pressure hold history unavailable for host")
	hostID           = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{0,127}$")
	digest           = regexp.MustCompile("^[a-f0-9]{64}$")
)

// One append-only row is both the transition and the audit record. The latest
// committed row is authoritative. No expiry column can automatically clear it.
const schema = `CREATE TABLE IF NOT EXISTS advisory_pressure_hold_v1 (
	host TEXT NOT NULL,
	revision INTEGER NOT NULL CHECK (revision > 0),
	held INTEGER NOT NULL CHECK (held IN (0,1)),
	evidence TEXT NOT NULL,
	actor TEXT,
	recorded_at_ns INTEGER NOT NULL,
	PRIMARY KEY (host, revision),
	UNIQUE (host, evidence),
	CHECK ((held = 1 AND actor IS NULL) OR (held = 0 AND actor IS NOT NULL))
)`

type Store struct{ db *sql.DB }

type State struct {
	Revision            int64
	Held                bool
	EvidenceDigest      string
	RecoveryActorDigest string
	RecordedAt          time.Time
}

// Open initializes only this independent schema in a caller-owned SQLite DB.
// The caller controls durability settings and is responsible for DB custody.
func Open(ctx context.Context, db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, ErrInvalid
	}
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return nil, err
	}
	return &Store{db}, nil
}

func (s *Store) Current(ctx context.Context, host string) (State, error) {
	var v State
	if !hostID.MatchString(host) {
		return v, ErrInvalid
	}
	var ns int64
	err := s.db.QueryRowContext(ctx, `SELECT revision, held, evidence, COALESCE(actor,''), recorded_at_ns
		FROM advisory_pressure_hold_v1 WHERE host=? ORDER BY revision DESC LIMIT 1`, host).
		Scan(&v.Revision, &v.Held, &v.EvidenceDigest, &v.RecoveryActorDigest, &ns)
	if errors.Is(err, sql.ErrNoRows) {
		return State{}, ErrUninitialized
	}
	if err != nil {
		return State{}, err
	}
	if !digest.MatchString(v.EvidenceDigest) || (!v.Held && !digest.MatchString(v.RecoveryActorDigest)) || ns <= 0 {
		return State{}, ErrInvalid
	}
	v.RecordedAt = time.Unix(0, ns).UTC()
	return v, nil
}

// Latch records a verified sustained-pressure decision. expected=0 means
// there is no row yet; it is not a grant or positive health decision.
func (s *Store) Latch(ctx context.Context, host string, expected int64, evidence string, now time.Time) error {
	return s.append(ctx, host, expected, true, evidence, nil, now)
}

// Recover requires independently authorized and verified recovery evidence.
// evidence is a digest already bound to this exact host, hold revision and
// fresh complete observation. The caller authenticates actor and evidence;
// this function enforces the supplied exclusive evidence deadline and CAS.
func (s *Store) Recover(ctx context.Context, host string, expected int64, evidence, actor string, now, expires time.Time) error {
	if expected <= 0 || !digest.MatchString(actor) || !now.Before(expires) {
		return ErrInvalid
	}
	return s.append(ctx, host, expected, false, evidence, actor, now)
}

func (s *Store) append(ctx context.Context, host string, expected int64, held bool, evidence string, actor any, now time.Time) error {
	ns := now.UnixNano()
	if !hostID.MatchString(host) || !digest.MatchString(evidence) || expected < 0 ||
		expected >= 9007199254740990 || ns <= 0 || !now.Equal(time.Unix(0, ns)) {
		return ErrInvalid
	}
	// A single SQLite write statement orders the read and append. A failed
	// insert cannot report a recovered state without its audit record.
	result, err := s.db.ExecContext(ctx, `INSERT INTO advisory_pressure_hold_v1
		(host,revision,held,evidence,actor,recorded_at_ns)
		SELECT ?,?,?,?, ?,? WHERE
		COALESCE((SELECT MAX(revision) FROM advisory_pressure_hold_v1 WHERE host=?),0)=?
		AND COALESCE((SELECT held FROM advisory_pressure_hold_v1 WHERE host=? ORDER BY revision DESC LIMIT 1),0)<>?
		AND NOT EXISTS (SELECT 1 FROM advisory_pressure_hold_v1 WHERE host=? AND evidence=?)
		AND COALESCE((SELECT recorded_at_ns FROM advisory_pressure_hold_v1 WHERE host=? ORDER BY revision DESC LIMIT 1),0)<=?`,
		host, expected+1, held, evidence, actor, ns, host, expected, host, held, host, evidence, host, ns)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}
