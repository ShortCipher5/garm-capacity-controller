package observations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dbhealth"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

const (
	MaxBatch      = 256
	MaxEventBytes = 32 << 10
)

var ErrArchive = errors.New("fleet observation archive unavailable or incompatible")

const schema = `
CREATE TABLE settings(
 id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, lineage TEXT NOT NULL,
 retention INTEGER NOT NULL, max_events INTEGER NOT NULL, removed INTEGER NOT NULL
) STRICT;
CREATE TABLE events(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, event_id TEXT NOT NULL,
 occurred INTEGER NOT NULL, repository TEXT NOT NULL, job_id TEXT NOT NULL,
 group_id TEXT NOT NULL, server TEXT NOT NULL, kind TEXT NOT NULL,
 workflow TEXT NOT NULL, profile TEXT NOT NULL, request_id TEXT NOT NULL,
 synthetic INTEGER NOT NULL, confidence TEXT NOT NULL, payload BLOB NOT NULL CHECK(length(payload)<=32768),
 UNIQUE(source,event_id)
) STRICT;
CREATE INDEX by_time ON events(occurred);
CREATE INDEX by_coverage ON events(synthetic,repository,job_id,kind,confidence,occurred);
CREATE INDEX by_job ON events(job_id,repository,seq);
CREATE INDEX by_repository ON events(repository,seq);
CREATE INDEX by_group ON events(group_id,seq);
CREATE INDEX by_server ON events(server,seq);
CREATE INDEX by_kind ON events(kind,seq);
CREATE INDEX by_request ON events(request_id,seq);
CREATE INDEX by_workflow ON events(workflow,seq);
CREATE INDEX by_profile ON events(profile,seq);`

type Archive struct {
	path     string
	timings  dbhealth.Timing
	db       *sql.DB
	site     string
	writable bool
}

func databasePath(directory string) (string, error) {
	st, err := os.Lstat(directory)
	resolved, resolveErr := filepath.EvalSymlinks(directory)
	if err != nil || resolveErr != nil || !filepath.IsAbs(directory) || resolved != directory || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return "", ErrArchive
	}
	return filepath.Join(directory, "observations.db"), nil
}

func connect(directory, lineage string, writable bool) (*Archive, error) {
	path, err := databasePath(directory)
	if err != nil || lineage == "" {
		return nil, ErrArchive
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, ErrArchive
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_busy_timeout=1000&_query_only=1"}
	if writable {
		u.RawQuery = "mode=rw&_busy_timeout=1000&_txlock=immediate&_synchronous=FULL"
	}
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return &Archive{path: path, db: db, site: fmt.Sprintf("%x", sha256.Sum256([]byte(lineage))), writable: writable}, nil
}

func validBounds(days, maxEvents int) bool {
	return days >= 1 && days <= 3650 && maxEvents >= 1 && maxEvents <= 1_000_000
}

// Init exclusively creates a new archive. Never migrate or overwrite an
// existing file implicitly, especially one belonging to another site.
func Init(directory, lineage string, retentionDays, maxEvents int) error {
	path, err := databasePath(directory)
	if err != nil || lineage == "" || !validBounds(retentionDays, maxEvents) {
		return ErrArchive
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrArchive
	}
	if err := f.Close(); err != nil {
		return err
	}
	a, err := connect(directory, lineage, true)
	if err != nil {
		return err
	}
	defer a.Close()
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(schema); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO settings VALUES(1,1,?,?,?,0)", a.site, retentionDays, maxEvents); err != nil {
		return err
	}
	return tx.Commit()
}

func Open(directory, lineage string, writable bool) (*Archive, error) {
	a, err := connect(directory, lineage, writable)
	if err != nil {
		return nil, err
	}
	var days, capacity int
	if a.db.QueryRow("SELECT retention,max_events FROM settings WHERE id=1 AND version=1 AND lineage=?", a.site).Scan(&days, &capacity) != nil || !validBounds(days, capacity) {
		a.Close()
		return nil, ErrArchive
	}
	return a, nil
}

func (a *Archive) Close() error { return a.db.Close() }

// Import commits an entire batch or none. An empty batch performs expiry on
// quiet sites. Identity collisions never replace previously observed facts.
func (a *Archive) Import(ctx context.Context, events []Event) (int, error) {
	return a.appendBatch(ctx, events, nil)
}

// Capture is for supervised producers replaying a bounded source window.
// It skips expired evidence and rechecks the independent source permission
// immediately before commit. Operator JSONL import remains strictly atomic.
func (a *Archive) Capture(ctx context.Context, events []Event, current func() bool) (int, error) {
	if current == nil || !current() {
		return 0, ErrArchive
	}
	return a.appendBatch(ctx, events, current)
}

func (a *Archive) appendBatch(ctx context.Context, events []Event, current func() bool) (count int, failure error) {
	defer func() { a.timings.Error(failure) }()
	if !a.writable || len(events) > MaxBatch {
		return 0, ErrInvalid
	}
	now := time.Now().UTC()
	started := time.Now()
	tx, err := a.db.BeginTx(ctx, nil)
	defer a.timings.Begin(started, err == nil)()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var days, capacity int
	if tx.QueryRowContext(ctx, "SELECT retention,max_events FROM settings WHERE id=1 AND version=1 AND lineage=?", a.site).Scan(&days, &capacity) != nil || !validBounds(days, capacity) {
		return 0, ErrArchive
	}
	cutoff := now.AddDate(0, 0, -days)
	inserted := 0
	for _, e := range events {
		if current != nil && e.OccurredAt.Before(cutoff) {
			continue
		}
		if e.validate(now) != nil || e.OccurredAt.Before(cutoff) {
			return 0, ErrInvalid
		}
		payload, err := json.Marshal(e)
		if err != nil || len(payload) > MaxEventBytes {
			return 0, ErrInvalid
		}
		// A pre-source observation remains historical context. Skip an
		// exact legacy replay without attaching today's source to the past.
		if current != nil && e.LegacyCaptureID != "" {
			var raw []byte
			err := tx.QueryRowContext(ctx, "SELECT payload FROM events WHERE source=? AND event_id=?", e.Source, e.LegacyCaptureID).Scan(&raw)
			if err == nil {
				var old Event
				if json.Unmarshal(raw, &old) != nil {
					return 0, ErrArchive
				}
				legacy := e
				legacy.AttemptSource, legacy.EventID, legacy.ObservedAt = "", e.LegacyCaptureID, old.ObservedAt
				b, err := json.Marshal(legacy)
				if err != nil {
					return 0, err
				}
				if bytes.Equal(raw, b) {
					continue
				}
			} else if !errors.Is(err, sql.ErrNoRows) {
				return 0, err
			}
		}
		var same bool
		err = tx.QueryRowContext(ctx, "SELECT payload=? FROM events WHERE source=? AND event_id=?", payload, e.Source, e.EventID).Scan(&same)
		if err == nil {
			if !same {
				// A later approved poll can witness the same provider endpoint
				// again. Preserve the first recorded observation time. Any
				// different identity, value or occurrence remains a conflict.
				if current == nil {
					return 0, ErrConflict
				}
				var previous []byte
				var old Event
				if err := tx.QueryRowContext(ctx, "SELECT payload FROM events WHERE source=? AND event_id=?", e.Source, e.EventID).Scan(&previous); err != nil {
					return 0, err
				}
				if json.Unmarshal(previous, &old) != nil {
					return 0, ErrArchive
				}
				e.ObservedAt = old.ObservedAt
				samePayload, err := json.Marshal(e)
				if err != nil || !bytes.Equal(previous, samePayload) {
					return 0, ErrConflict
				}
			}
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO events(source,event_id,occurred,repository,job_id,group_id,server,kind,workflow,profile,request_id,synthetic,confidence,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, e.Source, e.EventID, e.OccurredAt.UnixNano(), e.Repository, e.JobID, e.Group, e.Server, e.Kind, e.Workflow, e.Profile, e.RequestID, e.Synthetic, e.Confidence, payload)
		if err != nil {
			return 0, err
		}
		inserted++
	}
	// Retain the latest occurrence times, including on delayed delivery. A
	// monotonic sequence keeps older pages stable as new observations arrive.
	var removed int64
	for _, stmt := range []struct {
		q string
		n int64
	}{
		{"DELETE FROM events WHERE occurred<?", cutoff.UnixNano()},
		{"DELETE FROM events WHERE seq IN (SELECT seq FROM events ORDER BY occurred,seq LIMIT max(0,(SELECT count(*) FROM events)-?))", int64(capacity)},
	} {
		result, err := tx.ExecContext(ctx, stmt.q, stmt.n)
		if err != nil {
			return 0, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return 0, err
		}
		removed += count
	}
	if removed > 0 {
		if _, err := tx.ExecContext(ctx, "UPDATE settings SET removed=removed+?", removed); err != nil {
			return 0, err
		}
	}
	if current != nil && !current() {
		return 0, ErrArchive
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return inserted, nil
}

func (a *Archive) DatabaseHealth(ctx context.Context, producer *Archive) dbhealth.Values {
	v := a.timings.Sample(ctx, a.path, a.db)
	if producer != nil && producer.site == a.site && producer.path == a.path {
		producer.timings.Writes(v)
	}
	var days, events, removed int64
	if a.db.QueryRowContext(ctx, "SELECT retention,max_events,removed FROM settings WHERE id=1 AND version=1 AND lineage=?", a.site).Scan(&days, &events, &removed) == nil {
		v["retention_days"] = days
		v["max_events"] = events
		v["removed_total"] = removed
	}
	return v
}
