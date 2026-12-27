//go:build linux

package admission

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestDirJobJournalRetainsCompletionAcrossLateAssignmentAndRecordsConflict(t *testing.T) {
	size := Resources{CPU: 1000, RAM: 512, Disk: 1024, Runners: 1}
	now := time.Now().UTC()
	s := sqliteFixtureStore(t, Config{Global: size, Hosts: map[string]Host{
		"host": {Budget: size, Mode: "enabled", Healthy: true, ObservedAt: now},
	}, Pools: map[string]Pool{
		"pool": {Budget: size, Hosts: []string{"host"}},
	}, MaxObservationAge: time.Minute}, true)
	key := strings.Repeat("a", 64)
	if _, err := s.Admit(t.Context(), Request{Key: key, Host: "host", Pool: "pool", Resources: size}); err != nil {
		t.Fatal(err)
	}
	completed := guardedDirJobFact{
		OriginalSHA: strings.Repeat("b", 64), RunnerID: 9007199254740993,
		Job: cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: strings.Repeat("c", 64),
			RepositoryID: 10, WorkflowID: 20, RunID: 30, Attempt: 2}, JobID: 40},
		StartedAt: now.Add(-2 * time.Minute), CompletedAt: now.Add(-time.Minute), Conclusion: "success", ObservedAt: now,
	}
	late := completed
	late.CompletedAt, late.Conclusion, late.ObservedAt = time.Time{}, "", now.Add(-90*time.Second)
	conflict := late
	conflict.Job.Attempt.Attempt++
	if err := s.transaction(t.Context(), func(tx *sql.Tx) error {
		if err := initGuardedDirCatalog(tx); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO guarded_dir_charges VALUES(?,?,?,?,?,?)", key, key, completed.OriginalSHA, key, 1, "{}"); err != nil {
			return err
		}
		return initDirJobs(tx)
	}); err != nil {
		t.Fatal(err)
	}
	for _, event := range []guardedDirJobFact{completed, completed, late, conflict, conflict, completed} {
		if err := s.transaction(t.Context(), func(tx *sql.Tx) error {
			if err := initDirJobs(tx); err != nil {
				return err
			}
			return retainDirJob(tx, key, event, now)
		}); err != nil {
			t.Fatal(err)
		}
	}
	err := s.readTransaction(t.Context(), func(tx *sql.Tx) error {
		var record guardedDirJobFact
		if found, err := readDirJob(tx, key, "completed", &record); err != nil || !found || record != completed {
			t.Fatalf("terminal evidence changed: %+v, %v", record, err)
		}
		if found, err := readDirJob(tx, key, "conflict", &record); err != nil || !found || record != conflict {
			t.Fatalf("conflicting attempt was lost: %+v, %v", record, err)
		}
		var events, audits, releases int
		if err := tx.QueryRow(`SELECT
 (SELECT count(*) FROM guarded_dir_job_events WHERE request_key=?),
 (SELECT count(*) FROM audit WHERE request_key=? AND kind GLOB 'dir_job_*'),
 (SELECT count(*) FROM releases WHERE request_key=?)`, key, key, key).Scan(&events, &audits, &releases); err != nil {
			return err
		}
		if events != 3 || audits != 3 || releases != 0 {
			t.Fatalf("job replay or completion changed authority: events=%d audits=%d releases=%d", events, audits, releases)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestProvisioningIntervalsRequireOneOrderedOriginalPair(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec("CREATE TABLE audit(sequence INTEGER PRIMARY KEY, kind TEXT, request_key TEXT, recorded_at TEXT)"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	keys := []string{"ok", "future", "missing", "duplicate", "backwards", "reverse"}
	for _, k := range keys {
		a, b := dirCreateClaimAudit, dirStartClaimAudit
		if k == "reverse" {
			a, b = b, a
		}
		if err = sqliteAudit(tx, a, k, now); err != nil {
			t.Fatal(err)
		}
		end := now.Add(time.Second)
		if k == "future" {
			end = now.Add(time.Hour)
		}
		if k == "backwards" {
			end = now.Add(-time.Minute)
		}
		if k == "missing" {
			continue
		}
		if err = sqliteAudit(tx, b, k, end); err != nil {
			t.Fatal(err)
		}
		if k == "duplicate" {
			if err = sqliteAudit(tx, b, k, end); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, kind := range []string{"dir_original_lifecycle_recorded", "dir_original_started_observed", "dir_allocation_bound_at_placement"} {
		if err = sqliteAudit(tx, kind, "ok", now); err != nil {
			t.Fatal(err)
		}
	}
	phases := []string{dirCreateClaimAudit, dirBootstrapClaimAudit, dirBootstrapRetainedAudit, dirStartClaimAudit, "dir_job_assigned", "dir_job_completed", "dir_original_stop_claim_issued", dirReleaseAudit}
	for i, kind := range phases {
		if err := sqliteAudit(tx, kind, "complete", now.Add(time.Second*time.Duration(i))); err != nil {
			t.Fatal(err)
		}
	}
	got, err := dirAuditTimings(t.Context(), tx, append(keys, "complete"), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	events := map[string]map[string]time.Time{}
	for k, timeline := range got {
		events[k] = timeline.timeline()
	}
	if !events["ok"]["started_observed"].Equal(now) || !events["ok"]["placement"].Equal(now) || !events["ok"]["created_observed"].IsZero() || !events["duplicate"]["start_authorized"].IsZero() || !events["future"]["start_authorized"].IsZero() {
		t.Fatal(events)
	}
	for _, key := range keys {
		d := got[key].interval(dirCreateClaimAudit, dirStartClaimAudit)
		if key == "ok" && (d == nil || *d != time.Second) || key != "ok" && d != nil {
			t.Fatalf("unexpected interval %s %v", key, d)
		}
	}
	for i, kind := range phases[1:] {
		if d := got["complete"].interval(phases[i], kind); d == nil || *d != time.Second {
			t.Fatal(kind, d)
		}
	}
}
