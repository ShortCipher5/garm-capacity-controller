//go:build linux && cgo

package dirstorage

import (
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// dirFixture is a disposable test adapter, not the production admission DB or
// a substitute for GARM or the Incus guest. Each handle uses BEGIN IMMEDIATE.
type dirFixture struct {
	db     *sql.DB
	policy Policy
}

func (f dirFixture) transact(now time.Time, o *Observation, id, repo string, estimate int64, dispatch bool) error {
	tx, err := f.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Scope is enrolled in the same database as the holds. The caller cannot
	// substitute a healthier host, newer enrollment, or a different mount.
	var b Binding
	if err = tx.QueryRow("SELECT host, sequence, mount FROM binding").Scan(&b.Host, &b.Sequence, &b.MountIdentity); err != nil {
		return err
	}
	if b != f.policy.Binding || estimate <= 0 {
		return ErrUnqualified
	}
	var n, bytes int64
	if err = tx.QueryRow("SELECT count(*), coalesce(sum(estimate), 0) FROM holds").Scan(&n, &bytes); err != nil {
		return err
	}
	if dispatch {
		var existing int64
		var state string
		if err = tx.QueryRow("SELECT estimate, state FROM holds WHERE id = ? AND repo = ?", id, repo).Scan(&existing, &state); err != nil {
			return err
		}
		if state != "issued" || existing != estimate {
			return ErrUnqualified
		}
		// The candidate has already been charged once. Recheck against all
		// other holds plus the same estimate, never another estimate or ID.
		n--
		bytes -= existing
	}
	if n < 0 || bytes < 0 {
		return ErrUnqualified
	}
	if err = Authorize(now, f.policy, o, &Charged{b, uint64(n), uint64(bytes)}, uint64(estimate)); err != nil {
		return err
	}
	if dispatch {
		// Commit "unknown" before external handoff; process restart/response
		// loss cannot make this row re-dispatchable or remove its charge.
		_, err = tx.Exec("UPDATE holds SET state = 'unknown' WHERE id = ? AND state = 'issued'", id)
	} else {
		_, err = tx.Exec("INSERT INTO holds VALUES (?, ?, ?, 'issued')", id, repo, estimate)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (f dirFixture) create(now time.Time, o *Observation, id, repo string, estimate int64, backend func() error) error {
	if err := f.transact(now, o, id, repo, estimate, true); err != nil {
		return err
	}
	return backend()
}

func TestDisposableDirProviderDispatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture.sqlite")
	b := Binding{"disposable", 1, "fixture-directory-mount"}
	p := Policy{ModeBoundedDir, b, 100, 1, time.Minute}
	open := func() dirFixture {
		db, err := sql.Open("sqlite3", "file:"+path+"?_busy_timeout=3000&_txlock=immediate")
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = db.Close() })
		return dirFixture{db, p}
	}
	a, other := open(), open()
	if _, err := a.db.Exec(`
		CREATE TABLE binding(host TEXT NOT NULL, sequence INTEGER NOT NULL, mount TEXT NOT NULL) STRICT;
		CREATE TABLE holds(id TEXT PRIMARY KEY NOT NULL, repo TEXT NOT NULL, estimate INTEGER NOT NULL CHECK(estimate > 0),
			state TEXT NOT NULL CHECK(state IN ('issued', 'unknown'))) STRICT;
		INSERT INTO binding VALUES ('disposable', 1, 'fixture-directory-mount');
	`); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	fresh := Observation{b, now, 300}
	type outcome struct {
		id  string
		err error
	}
	results := make(chan outcome, 2)
	start := make(chan struct{})
	var w sync.WaitGroup
	for i, f := range []dirFixture{a, other} {
		id := []string{"repo-a", "repo-b"}[i]
		w.Add(1)
		go func() {
			defer w.Done()
			<-start
			results <- outcome{id, f.transact(now, &fresh, id, id, 200, false)}
		}()
	}
	close(start)
	w.Wait()
	close(results)
	var winner, loser string
	for r := range results {
		switch {
		case r.err == nil:
			winner = r.id
		case errors.Is(r.err, ErrConcurrency):
			loser = r.id
		default:
			t.Fatalf("unexpected result: %v", r.err)
		}
	}
	if winner == "" || loser == "" {
		t.Fatal("expected one issue and one cap denial across independent writers")
	}

	var calls atomic.Int64
	unknown := errors.New("fixture lost acknowledgement")
	backend := func() error { calls.Add(1); return unknown }
	later := now.Add(2 * time.Minute)
	low := Observation{b, later, 299}
	wrong := Observation{Binding{b.Host, b.Sequence, "different-mount"}, later, 300}
	for _, tc := range []struct {
		o   *Observation
		err error
	}{
		{nil, ErrUnqualified}, {&fresh, ErrUnqualified}, {&wrong, ErrUnqualified}, {&low, ErrHeadroom},
	} {
		if err := other.create(later, tc.o, winner, winner, 200, backend); !errors.Is(err, tc.err) {
			t.Fatalf("final fence: want %v got %v", tc.err, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("refused dispatch reached backend")
	}
	renewed := Observation{b, later, 300}
	if err := a.create(later, &renewed, winner, loser, 200, backend); err == nil || calls.Load() != 0 {
		t.Fatal("other repo reached backend using winner's grant")
	}
	if err := a.create(later, &renewed, winner, winner, 200, backend); !errors.Is(err, unknown) {
		t.Fatalf("fixture backend not invoked: %v", err)
	}
	if err := a.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := other.db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := open()
	if err := reopened.create(later, &renewed, winner, winner, 200, backend); !errors.Is(err, ErrUnqualified) {
		t.Fatalf("unknown dispatch was not retained after reopen: %v", err)
	}
	if err := reopened.transact(later, &renewed, loser, loser, 200, false); !errors.Is(err, ErrConcurrency) {
		t.Fatalf("unknown dispatch did not hold cap across repos: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatal("expected exactly one simulated provider side effect")
	}
}
