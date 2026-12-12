package admission

import (
	"database/sql"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestDirHistoryWindowAndConflictingOriginals(t *testing.T) {
	ctx := t.Context()
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	end := time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC)
	from := end.Add(-cihealth.MaxJobSizingReviewWindow)
	scope := cihealth.TrendScope{Source: "fixture", RepositoryID: 10, WorkflowID: 20}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		// Exercise just the immutable assignment selection, without provisioning.
		if _, err := tx.Exec(`CREATE TABLE guarded_dir_charges(request_key TEXT PRIMARY KEY,payload TEXT)`); err != nil {
			return err
		}
		if err := initDirJobs(tx); err != nil {
			return err
		}
		add := func(key, kind string, workflow, job int64, at time.Time) {
			t.Helper()
			if kind == "assigned" {
				if _, err := tx.Exec(`INSERT INTO guarded_dir_charges VALUES(?, '{"repository_id":"repo"}')`, key); err != nil {
					t.Fatal(err)
				}
			}
			raw, err := json.Marshal(guardedDirJobFact{
				Job:        cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: scope.Source, RepositoryID: scope.RepositoryID, WorkflowID: workflow, RunID: job, Attempt: 1}, JobID: job},
				ObservedAt: at,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec("INSERT INTO guarded_dir_job_events VALUES(?,?,?)", key, kind, string(raw)); err != nil {
				t.Fatal(err)
			}
		}
		check := func(limit int, limited bool, want ...string) {
			t.Helper()
			keys, partial, err := dirHistoryKeys(ctx, tx, scope, "repo", end, limit)
			if err != nil || partial != limited || !slices.Equal(keys, want) {
				t.Fatalf("selected %v, partial=%v, err=%v; want %v, partial=%v", keys, partial, err, want, limited)
			}
		}
		add("old", "assigned", 20, 1, from.Add(-time.Nanosecond))
		add("long", "assigned", 20, 2, from.Add(-time.Second))
		add("long", "completed", 20, 2, from)
		add("first", "assigned", 20, 3, from.Add(time.Nanosecond))
		add("recent", "assigned", 20, 4, end)
		add("future", "assigned", 20, 5, end.Add(time.Nanosecond))
		check(3, false, "recent", "first", "long")
		check(2, true, "recent", "first")
		add("duplicate", "assigned", 20, 1, end)
		add("first", "conflict", 20, 6, end)
		check(5, true, "recent", "long")
		add("lower", "assigned", 1, 7, end.Add(-time.Nanosecond))
		add("later", "assigned", 21, 8, end.Add(time.Nanosecond))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	latest, err := s.GuardedDirHistoricalScopes(ctx, scope.Source, []int64{scope.RepositoryID}, from, end, 1)
	if err != nil || !slices.Equal(latest, []cihealth.TrendScope{scope}) {
		t.Fatalf("latest scopes %v: %v", latest, err)
	}
}
