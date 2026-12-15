package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// DirJobHistoryRow is an original job sighting. A still-unfinished entry
// describes its last recorded assignment, never current runner occupancy.
type DirJobHistoryRow struct {
	GroupID                            string
	Timeline                           map[string]time.Time
	Job                                cihealth.JobKey
	CreateToStartClaim                 *time.Duration
	ObservedAt, StartedAt, CompletedAt time.Time
	RunnerID                           int64
	Host, Profile                      string
	Revision                           int64
	Conclusion                         string
	Resources                          Resources
	Usage                              *cihealth.ObservedAllocationUsage
}

// Immutable GitHub receipts use UTC RFC3339Nano. Strip the trailing Z before
// comparing them so whole seconds and shorter fractional prefixes sort first.
func dirHistoryTime(at time.Time) string {
	return strings.TrimSuffix(at.UTC().Format(time.RFC3339Nano), "Z")
}

// GuardedDirHistoricalScopes lists distinct enrolled source/repository/workflow
// scopes with an original guarded-dir assignment in [since, through]. It lets
// advisory readers include workflows that were idle during the latest poll.
func (s *SQLiteStore) GuardedDirHistoricalScopes(ctx context.Context, sourceID string, githubRepoIDs []int64, since, through time.Time, limit int) ([]cihealth.TrendScope, error) {
	if s == nil || sourceID == "" || len(githubRepoIDs) == 0 || len(githubRepoIDs) > 256 || since.IsZero() || through.IsZero() || since.After(through) || limit <= 0 || limit > 256 {
		return nil, ErrGuardedDirLifecycle
	}
	out := []cihealth.TrendScope{}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var installed bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='guarded_dir_job_events')").Scan(&installed); err != nil || !installed {
			return err
		}
		query := `SELECT json_extract(e.payload,'$.job.Attempt.RepositoryID'), json_extract(e.payload,'$.job.Attempt.WorkflowID')
FROM guarded_dir_job_events e WHERE e.kind='assigned' AND json_extract(e.payload,'$.job.Attempt.Source')=?
  AND rtrim(json_extract(e.payload,'$.observed_at'),'Z') BETWEEN ? AND ?
  AND json_extract(e.payload,'$.job.Attempt.RepositoryID') IN (` + strings.TrimSuffix(strings.Repeat("?,", len(githubRepoIDs)), ",") + `)
GROUP BY 1,2 ORDER BY max(rtrim(json_extract(e.payload,'$.observed_at'),'Z')) DESC,1,2 LIMIT ?`
		args := make([]any, 0, len(githubRepoIDs)+4)
		args = append(args, sourceID, dirHistoryTime(since), dirHistoryTime(through))
		for _, id := range githubRepoIDs {
			if id <= 0 {
				return ErrGuardedDirLifecycle
			}
			args = append(args, id)
		}
		args = append(args, limit)
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var scope cihealth.TrendScope
			if err := rows.Scan(&scope.RepositoryID, &scope.WorkflowID); err != nil || scope.RepositoryID <= 0 || scope.WorkflowID <= 0 {
				return ErrGuardedDirLifecycle
			}
			scope.Source = sourceID
			out = append(out, scope)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GuardedDirJobHistory reads only the original job, stock registration,
// allocation and execution plan for a positively authorized repository/workflow.
// Retirement never deletes these records. Conflicting originals are omitted.
func (s *SQLiteStore) GuardedDirJobHistory(ctx context.Context, scope cihealth.TrendScope, repo demandrepair.CIRepository, through time.Time) ([]DirJobHistoryRow, bool, error) {
	if scope.Source == "" || scope.WorkflowID <= 0 || scope.RepositoryID <= 0 || scope.RepositoryID != repo.GitHubID || repo.GarmID == "" || through.IsZero() {
		return nil, false, ErrGuardedDirLifecycle
	}
	const limit = 64
	var out []DirJobHistoryRow
	var limited bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var installed bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='guarded_dir_job_events')").Scan(&installed); err != nil || !installed {
			return err
		}
		keys, incomplete, err := dirHistoryKeys(ctx, tx, scope, repo.GarmID, through, limit)
		if err != nil {
			return err
		}
		limited = incomplete
		timings, audits, err := dirProvisioningIntervals(ctx, tx, keys, through)
		if err != nil {
			return err
		}
		lanes, err := dirLaneTableExists(tx)
		if err != nil {
			return err
		}
		var countersInstalled bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='guarded_dir_counter_points')").Scan(&countersInstalled); err != nil {
			return err
		}
		for _, key := range keys {
			if err := ctx.Err(); err != nil {
				return err
			}
			var fact, completed guardedDirJobFact
			ok, err := readDirJob(tx, key, "assigned", &fact)
			if err != nil || !ok {
				return ErrGuardedDirLifecycle
			}
			assignedAt := fact.ObservedAt
			if ok, err = readDirJob(tx, key, "completed", &completed); err != nil {
				return err
			} else if ok {
				if fact.Job != completed.Job || fact.RunnerID != completed.RunnerID || fact.OriginalSHA != completed.OriginalSHA || !fact.StartedAt.Equal(completed.StartedAt) {
					return ErrGuardedDirLifecycle
				}
				fact = completed
			}
			if fact.ObservedAt.After(through) || fact.ObservedAt.Before(through.Add(-cihealth.MaxJobSizingReviewWindow)) {
				continue
			}
			id := fact.Job.Attempt
			if id.Source != scope.Source || id.RepositoryID != scope.RepositoryID || id.WorkflowID != scope.WorkflowID || id.RunID <= 0 || id.Attempt <= 0 || fact.Job.JobID <= 0 ||
				fact.StartedAt.IsZero() || fact.ObservedAt.Before(fact.StartedAt) || (!fact.CompletedAt.IsZero() && (fact.CompletedAt.Before(fact.StartedAt) || fact.CompletedAt.After(fact.ObservedAt))) {
				return ErrGuardedDirLifecycle
			}
			var original nativeidentity.DirIncarnation
			if err := readDirEvent(tx, key, "started", &original); err != nil || !original.Valid() || original.Digest() != fact.OriginalSHA {
				return ErrGuardedDirLifecycle
			}
			a := original.PreStart.Allocation
			stock, err := readDirStockOrigin(tx, key, a)
			if err != nil || a.RepositoryID != repo.GarmID || stock.Runner.RunnerID != fact.RunnerID || stock.Runner.GitHubURL != "https://"+repo.Host+"/"+repo.Owner+"/"+repo.Name {
				return ErrGuardedDirLifecycle
			}
			plan, err := executionPlanRecord(tx, key)
			if err != nil || plan.Request.Host != a.Host || plan.Request.Pool != a.GARMPoolID {
				return ErrGuardedDirLifecycle
			}
			row := DirJobHistoryRow{CreateToStartClaim: timings[key], Job: fact.Job, ObservedAt: fact.ObservedAt, StartedAt: fact.StartedAt, CompletedAt: fact.CompletedAt, RunnerID: fact.RunnerID, Host: a.Host, Conclusion: fact.Conclusion, Resources: plan.Request.Resources}
			row.GroupID = a.GroupID
			row.Timeline = dirJobTimeline(tx, plan.Request, original, through, assignedAt, stock.Runner.ObservedAt, audits[key])
			// GitHub can choose another job for a registered runner. Only
			// show the originating admission when the exact demand matches.
			if lanes {
				var raw string
				err := tx.QueryRowContext(ctx, `SELECT min(a.recorded_at) FROM guarded_dir_lane_reservations r JOIN audit a
 ON a.sequence=r.recorded_seq AND a.kind='guarded_dir_lane_reserved' AND a.request_key=r.lane_id
 WHERE r.request_key=? AND r.group_id=? AND r.pool=? AND r.host=? AND r.controller=?
 AND r.repository_numeric_id=? AND r.workflow_definition_id=? AND r.workflow_job_id=?
 AND r.state IN ('consumed','released') HAVING count(*)=1`, a.RequestKey, a.GroupID, a.GARMPoolID, a.Host, a.Controller, id.RepositoryID, id.WorkflowID, fact.Job.JobID).Scan(&raw)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				if at, e := time.Parse(time.RFC3339Nano, raw); e == nil && !at.IsZero() && !at.After(through) {
					row.Timeline["lane_reserved"] = at.UTC()
				}
			}
			// A profile may since have been edited or retired. Select the immutable
			// revision in force when this exact consumed grant was issued.
			var raw, hash string
			err = tx.QueryRowContext(ctx, `SELECT p.payload,p.payload_hash FROM broker_pool_profiles p WHERE p.pool=? AND p.record_sequence <
    (SELECT b.sequence FROM broker_grants g JOIN broker_grant_batches b ON g.batch_id=b.batch_id
     JOIN audit a ON a.sequence=b.sequence AND a.kind='broker_grants_issued' AND a.request_key=b.batch_id WHERE g.state='consumed' AND g.request_key=?)
    ORDER BY p.record_sequence DESC LIMIT 1`, a.GARMPoolID, key).Scan(&raw, &hash)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if err == nil {
				var profile BrokerPoolProfile
				if json.Unmarshal([]byte(raw), &profile) != nil || !validBrokerProfile(profile) {
					return ErrBrokerProfile
				}
				canonical, digest, err := grantHash(profile)
				if err != nil || canonical != raw || digest != hash {
					return ErrBrokerProfile
				}
				execution := plan.Execution
				execution.Name = ""
				if profile.Pool == a.GARMPoolID && profile.Repository == repo.GarmID && profile.Authority == stock.Authority && profile.Resources == plan.Request.Resources && reflect.DeepEqual(profile.Execution, execution) {
					row.Profile, row.Revision = profile.SizeProfile, profile.Sequence
				}
			}
			if countersInstalled {
				row.Usage, err = dirAllocationUsage(ctx, tx, key, original, fact)
				if err != nil {
					return err
				}
			}
			out = append(out, row)
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return out, limited, nil
}

// Check uniqueness across the entire journal before selecting the latest
// observations. The display cap applies only within the history window.
// Conflicting originals cannot supply measurements or imply complete coverage.
func dirHistoryKeys(ctx context.Context, tx *sql.Tx, scope cihealth.TrendScope, repository string, through time.Time, limit int) ([]string, bool, error) {
	rows, err := tx.QueryContext(ctx, `WITH assignments AS (
  SELECT request_key, rowid AS assigned_order, payload,
    count(*) OVER (PARTITION BY json_extract(payload,'$.job')) AS originals
  FROM guarded_dir_job_events
  WHERE kind='assigned' AND json_extract(payload,'$.job.Attempt.Source')=?
    AND json_extract(payload,'$.job.Attempt.RepositoryID')=? AND json_extract(payload,'$.job.Attempt.WorkflowID')=?
)
SELECT a.request_key, a.originals != 1 OR EXISTS (
 SELECT 1 FROM guarded_dir_job_events x WHERE x.request_key=a.request_key AND x.kind='conflict'
) FROM assignments a JOIN guarded_dir_charges c ON a.request_key=c.request_key
LEFT JOIN guarded_dir_job_events d ON d.request_key=a.request_key AND d.kind='completed'
WHERE json_extract(c.payload,'$.repository_id')=?
  AND rtrim(json_extract(coalesce(d.payload,a.payload),'$.observed_at'),'Z') BETWEEN ? AND ?
ORDER BY a.assigned_order DESC LIMIT ?`, scope.Source, scope.RepositoryID, scope.WorkflowID, repository,
		dirHistoryTime(through.Add(-cihealth.MaxJobSizingReviewWindow)), dirHistoryTime(through), limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var keys []string
	limited := false
	for rows.Next() {
		var key string
		var conflict bool
		if err := rows.Scan(&key, &conflict); err != nil {
			return nil, false, err
		}
		if conflict || len(keys) >= limit {
			limited = true
			continue
		}
		keys = append(keys, key)
	}
	return keys, limited, rows.Err()
}

// dirProvisioningIntervals measures a single writer clock between two unique,
// durable decisions. It never infers registration or boot from job timestamps.
func dirProvisioningIntervals(ctx context.Context, tx *sql.Tx, keys []string, through time.Time) (map[string]*time.Duration, map[string]map[string]time.Time, error) {
	stages := map[string]string{
		"dir_allocation_bound_at_placement": "placement",
		dirCreateClaimAudit:                 "create_authorized",
		"dir_original_pre_start_observed":   "created_observed",
		dirStartClaimAudit:                  "start_authorized",
		"dir_original_started_observed":     "started_observed",
		"dir_original_delete_claim_issued":  "delete_authorized",
		"dir_original_delete_observed":      "delete_observed",
		dirReleaseAudit:                     "released",
	}
	observations := map[string]map[string]time.Time{}
	result := map[string]*time.Duration{}
	if len(keys) == 0 {
		return result, observations, nil
	}
	args := []any{}
	for _, key := range keys {
		args = append(args, key)
		observations[key] = map[string]time.Time{}
	}
	rows, err := tx.QueryContext(ctx, `SELECT request_key, kind, recorded_at FROM audit
 WHERE request_key IN (`+strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")+`) ORDER BY sequence`, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	first := map[string]time.Time{}
	count := map[string]int{}
	seen := map[[2]string]bool{}
	for rows.Next() {
		var key, kind, raw string
		if err = rows.Scan(&key, &kind, &raw); err != nil {
			return nil, nil, err
		}
		stage := stages[kind]
		if stage == "" {
			continue
		}
		at, e := time.Parse(time.RFC3339Nano, raw)
		k := [2]string{key, kind}
		if seen[k] {
			delete(observations[key], stage)
		} else if e == nil && !at.IsZero() && !at.After(through) {
			observations[key][stage] = at.UTC()
		}
		seen[k] = true
		if kind != dirCreateClaimAudit && kind != dirStartClaimAudit {
			continue
		}
		count[key]++
		if count[key] > 2 {
			delete(result, key)
			continue
		}
		if e != nil || at.IsZero() || at.After(through) {
			continue
		}
		if count[key] == 1 && kind == dirCreateClaimAudit {
			first[key] = at
		}
		if start, ok := first[key]; ok && count[key] == 2 && kind == dirStartClaimAudit && !at.Before(start) {
			elapsed := at.Sub(start)
			if start.Add(elapsed).Equal(at) {
				result[key] = &elapsed
			}
		}
	}
	return result, observations, rows.Err()
}

// Receipt and audit times use distinct names. In particular an issued
// claim does not witness creation, running processes, or slot release.
func dirJobTimeline(tx *sql.Tx, req Request, original nativeidentity.DirIncarnation, through, assigned, registered time.Time, out map[string]time.Time) map[string]time.Time {
	add := func(stage string, t time.Time) {
		if !t.IsZero() && !t.After(through) {
			out[stage] = t.UTC()
		}
	}
	add("registration_observed", registered)
	add("assignment_observed", assigned)
	var deleted DirDeleteRecord
	var proof nativeidentity.DirRetainedProcessEnvelope
	// The signed process statement was verified before immutable insertion.
	// Match its commitment and the exact incarnation again at display time.
	if readDirEvent(tx, req.Key, "delete", &deleted) == nil && json.Unmarshal(deleted.RetainedProcess, &proof) == nil &&
		proof.Statement.OriginalSHA256 == original.Digest() && proof.Statement.DeleteClaim == deleted.Claim &&
		proof.Statement.DeleteID == deleted.Operation && proof.Statement.TerminalRecord() == deleted.ProcessRecord {
		add("process_retired", proof.Statement.CompletedAt)
	}
	if at, ok := out["released"]; ok {
		delete(out, "released")
		var record dirReleaseRecord
		release, err := releaseRecord(tx, req.Key)
		if err == nil && release.Request == req && release.ReleasedAt.Equal(at) &&
			readDirEvent(tx, req.Key, "release", &record) == nil && record.Original == original && record.Request == req {
			if raw, err := json.Marshal(record); err == nil && release.AbsenceDigest == evidenceDigest(raw) {
				add("released", at)
			}
		}
	}
	return out
}
