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
	// Populated only for the opt-in observation projection. Never carried on
	// the job-usage dashboard or used to construct an execution request.
	RequestKey, Pool                                                   string
	Points                                                             []cihealth.AllocationCounterPoint
	GroupID                                                            string
	Timeline                                                           map[string]time.Time
	Authorization, Bootstrap, Cleanup, Charged, Assignment, Retirement *time.Duration
	Job                                                                cihealth.JobKey
	CreateToStartClaim                                                 *time.Duration
	ObservedAt, StartedAt, CompletedAt                                 time.Time
	RunnerID                                                           int64
	Host, Profile                                                      string
	Revision                                                           int64
	Conclusion                                                         string
	Resources                                                          Resources
	Usage                                                              *cihealth.ObservedAllocationUsage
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
	return s.guardedDirJobHistory(ctx, scope, repo, through, false)
}

// GuardedDirJobEvidence retains original identity and only those counter
// points which survived the same single-incarnation allocation validation.
func (s *SQLiteStore) GuardedDirJobEvidence(ctx context.Context, scope cihealth.TrendScope, repo demandrepair.CIRepository, through time.Time) ([]DirJobHistoryRow, bool, error) {
	return s.guardedDirJobHistory(ctx, scope, repo, through, true)
}

func (s *SQLiteStore) guardedDirJobHistory(ctx context.Context, scope cihealth.TrendScope, repo demandrepair.CIRepository, through time.Time, capture bool) ([]DirJobHistoryRow, bool, error) {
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
		timings, err := dirAuditTimings(ctx, tx, keys, through)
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
			events := timings[key]
			row := DirJobHistoryRow{
				Authorization:      events.interval("dir_allocation_bound_at_placement", dirCreateClaimAudit),
				Bootstrap:          events.interval(dirBootstrapClaimAudit, dirBootstrapRetainedAudit),
				CreateToStartClaim: events.interval(dirCreateClaimAudit, dirStartClaimAudit),
				Assignment:         events.interval(dirStartClaimAudit, "dir_job_assigned"),
				Retirement:         events.interval("dir_job_completed", dirReleaseAudit),
				Cleanup:            events.interval("dir_original_stop_claim_issued", dirReleaseAudit),
				Charged:            events.interval("dir_allocation_bound_at_placement", dirReleaseAudit),
				Job:                fact.Job, ObservedAt: fact.ObservedAt, StartedAt: fact.StartedAt, CompletedAt: fact.CompletedAt, RunnerID: fact.RunnerID, Host: a.Host, Conclusion: fact.Conclusion, Resources: plan.Request.Resources}
			row.GroupID = a.GroupID
			row.Timeline = dirJobTimeline(tx, plan.Request, original, through, assignedAt, stock.Runner.ObservedAt, events.timeline())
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
			if _, ok := row.Timeline["released"]; !ok {
				row.Charged = nil
				row.Retirement = nil
				row.Cleanup = nil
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
			var points *[]cihealth.AllocationCounterPoint
			if capture {
				row.RequestKey, row.Pool = key, a.GARMPoolID
				points = &row.Points
			}
			if countersInstalled {
				row.Usage, err = dirAllocationUsage(ctx, tx, key, original, fact, points)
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

func (t dirAuditTimeline) timeline() map[string]time.Time {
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
	out := map[string]time.Time{}
	for kind, stage := range stages {
		if p := t[kind]; !p.at.IsZero() {
			out[stage] = p.at.UTC()
		}
	}
	return out
}

// Read the bounded set of lifecycle endpoints in one audit scan. A duplicate
// invalidates only the intervals which need that endpoint. Audit order and
// wall clock order must agree. No timestamp is inferred from a later event.
type dirAuditPoint struct {
	sequence int64
	at       time.Time
}
type dirAuditTimeline map[string]dirAuditPoint

func (t dirAuditTimeline) interval(begin, end string) *time.Duration {
	a, b := t[begin], t[end]
	if a.at.IsZero() || b.at.IsZero() || a.sequence >= b.sequence || b.at.Before(a.at) {
		return nil
	}
	elapsed := b.at.Sub(a.at)
	if !a.at.Add(elapsed).Equal(b.at) {
		return nil
	}
	return &elapsed
}
func dirAuditTimings(ctx context.Context, tx *sql.Tx, keys []string, through time.Time) (map[string]dirAuditTimeline, error) {
	result := map[string]dirAuditTimeline{}
	if len(keys) == 0 {
		return result, nil
	}
	args := []any{"dir_original_pre_start_observed", "dir_original_started_observed", "dir_original_delete_observed", "dir_original_delete_claim_issued", "dir_allocation_bound_at_placement", dirCreateClaimAudit, dirBootstrapClaimAudit, dirBootstrapRetainedAudit, dirStartClaimAudit, "dir_job_assigned", "dir_job_completed", "dir_original_stop_claim_issued", dirReleaseAudit}
	kinds := strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")
	for _, key := range keys {
		args = append(args, key)
	}
	rows, err := tx.QueryContext(ctx, `SELECT request_key,kind,recorded_at,sequence FROM audit WHERE kind IN (`+kinds+`) AND request_key IN (`+strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, kind, raw string
		var seq int64
		if err := rows.Scan(&key, &kind, &raw, &seq); err != nil {
			return nil, err
		}
		if result[key] == nil {
			result[key] = dirAuditTimeline{}
		}
		at, e := time.Parse(time.RFC3339Nano, raw)
		if _, duplicate := result[key][kind]; duplicate || e != nil || at.After(through) {
			at = time.Time{}
		}
		result[key][kind] = dirAuditPoint{seq, at}
	}
	return result, rows.Err()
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
