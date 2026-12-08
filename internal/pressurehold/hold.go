// Package pressurehold stores advisory hold transitions. It is not a scheduler,
// evidence verifier, operator authentication layer, or production store setup.
package pressurehold

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"regexp"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
)

var (
	ErrInvalid        = errors.New("invalid pressure hold transition")
	ErrConflict       = errors.New("pressure hold revision or state changed")
	ErrRetentionLimit = errors.New("pressure hold audit retention limit reached")
	ErrUninitialized  = errors.New("pressure hold history unavailable for host")
	hostID            = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{0,127}$")
	digest            = regexp.MustCompile("^[a-f0-9]{64}$")
)

// One append-only row is both the transition and the audit record. The latest
// committed row is authoritative. No expiry column can automatically clear it.
// An odd limit admits a final latch, never a final clear. Reaching this
// bound leaves the host held until an independently reviewed retention plan
// exists. Do not prune online: the rows also prevent evidence replay.
const maxRevisions int64 = 4095

const schema = `CREATE TABLE IF NOT EXISTS advisory_pressure_hold_v1 (
	host TEXT NOT NULL,
	revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 4095),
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
	if !digest.MatchString(v.EvidenceDigest) || (!v.Held && !digest.MatchString(v.RecoveryActorDigest)) || ns <= 0 || v.Revision <= 0 || v.Revision > maxRevisions || v.Held != (v.Revision%2 == 1) {
		return State{}, ErrInvalid
	}
	v.RecordedAt = time.Unix(0, ns).UTC()
	return v, nil
}

// Latch records a verified sustained-pressure decision. expected=0 means
// there is no row yet; it is not a grant or positive health decision.
func (s *Store) Latch(ctx context.Context, host string, expected int64, evidence string, now time.Time) error {
	return s.append(ctx, host, expected, true, evidence, nil, now, now)
}

// Recover requires independently authorized and verified recovery evidence.
// evidence is a digest already bound to this exact host, hold revision and
// fresh complete observation from the current verified boot and enrollment.
// The caller authenticates actor and evidence and rechecks that identity;
// this function enforces capture after the hold, deadline, and CAS.
func (s *Store) Recover(ctx context.Context, host string, expected int64, evidence, actor string, now, captured, expires time.Time) error {
	if expected <= 0 || !digest.MatchString(actor) || !now.Before(expires) || captured.After(now) {
		return ErrInvalid
	}
	return s.append(ctx, host, expected, false, evidence, actor, now, captured)
}

func (s *Store) append(ctx context.Context, host string, expected int64, held bool, evidence string, actor any, now, captured time.Time) error {
	ns, captureNS := now.UnixNano(), captured.UnixNano()
	if !hostID.MatchString(host) || !digest.MatchString(evidence) || expected < 0 ||
		ns <= 0 || captureNS <= 0 || !now.Equal(time.Unix(0, ns)) || !captured.Equal(time.Unix(0, captureNS)) {
		return ErrInvalid
	}
	if expected >= maxRevisions {
		return ErrRetentionLimit
	}
	// Keep one CAS statement as the only transition/audit write. A guarded
	// caller uses a transaction so a lock wait cannot commit an expired
	// decision; the final authority check can still roll the insert back.
	exec := s.db.ExecContext
	var tx *sql.Tx
	if observerlease.Bound(ctx) {
		if err := observerlease.Check(ctx); err != nil {
			return err
		}
		conn, restore, err := s.nonwaitingConnection(ctx)
		if err != nil {
			return err
		}
		defer restore()
		tx, err = conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := observerlease.CheckHeadroom(ctx, commitHeadroom); err != nil {
			return err
		}
		exec = tx.ExecContext
	}
	result, err := exec(ctx, `INSERT INTO advisory_pressure_hold_v1
		(host,revision,held,evidence,actor,recorded_at_ns)
		SELECT ?,?,?,?, ?,? WHERE
		COALESCE((SELECT MAX(revision) FROM advisory_pressure_hold_v1 WHERE host=?),0)=?
		AND COALESCE((SELECT held FROM advisory_pressure_hold_v1 WHERE host=? ORDER BY revision DESC LIMIT 1),0)<>?
		AND NOT EXISTS (SELECT 1 FROM advisory_pressure_hold_v1 WHERE host=? AND evidence=?)
		AND COALESCE((SELECT recorded_at_ns FROM advisory_pressure_hold_v1 WHERE host=? ORDER BY revision DESC LIMIT 1),0)<?`,
		host, expected+1, held, evidence, actor, ns, host, expected, host, held, host, evidence, host, captureNS)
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
	if tx != nil {
		if err := observerlease.CheckHeadroom(ctx, commitHeadroom); err != nil {
			return err
		}
		return tx.Commit()
	}
	return nil
}

// Known SQLite busy-handler waits must never start at a guarded commit edge.
// A small extra margin is reserved for local completion; it is not a claim
// that an OS process cannot be suspended or that fsync is time-bounded.
const commitHeadroom = 50 * time.Millisecond

func (s *Store) nonwaitingConnection(ctx context.Context) (*sql.Conn, func(), error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, nil, err
	}
	var previous int
	if err := conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&previous); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	restore := func() {
		release, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := conn.ExecContext(release, "PRAGMA busy_timeout = "+strconv.Itoa(previous)); err != nil {
			// Never return a connection with unknown settings to the pool.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		_ = conn.Close()
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout = 0"); err != nil {
		restore()
		return nil, nil, err
	}
	return conn, restore, nil
}
