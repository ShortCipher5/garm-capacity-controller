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
	Job                                cihealth.JobKey
	ObservedAt, StartedAt, CompletedAt time.Time
	RunnerID                           int64
	Host, Profile                      string
	Revision                           int64
	Conclusion                         string
	Resources                          Resources
	Usage                              *cihealth.ObservedAllocationUsage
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
		query := `SELECT DISTINCT json_extract(e.payload,'$.job.Attempt.RepositoryID'), json_extract(e.payload,'$.job.Attempt.WorkflowID')
FROM guarded_dir_job_events e WHERE e.kind='assigned' AND json_extract(e.payload,'$.job.Attempt.Source')=?
  AND json_extract(e.payload,'$.observed_at')>=? AND json_extract(e.payload,'$.observed_at')<=?
  AND json_extract(e.payload,'$.job.Attempt.RepositoryID') IN (` + strings.TrimSuffix(strings.Repeat("?,", len(githubRepoIDs)), ",") + `)
ORDER BY 1,2 LIMIT ?`
		args := make([]any, 0, len(githubRepoIDs)+4)
		args = append(args, sourceID, since.UTC().Format(time.RFC3339Nano), through.UTC().Format(time.RFC3339Nano))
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
		// Only the original assigned event identifies membership. Take completion
		// from its own event, under the same SQLite read snapshot.
		rows, err := tx.QueryContext(ctx, `WITH unique_jobs AS (
  SELECT min(request_key) AS request_key, max(rowid) AS assigned_order
  FROM guarded_dir_job_events
  WHERE kind='assigned' AND json_extract(payload,'$.job.Attempt.Source')=?
    AND json_extract(payload,'$.job.Attempt.RepositoryID')=? AND json_extract(payload,'$.job.Attempt.WorkflowID')=?
  GROUP BY json_extract(payload,'$.job') HAVING count(*)=1
)
SELECT u.request_key FROM unique_jobs u JOIN guarded_dir_charges c ON u.request_key=c.request_key
WHERE json_extract(c.payload,'$.repository_id')=? AND NOT EXISTS (
 SELECT 1 FROM guarded_dir_job_events x WHERE x.request_key=u.request_key AND x.kind='conflict'
) ORDER BY u.assigned_order DESC LIMIT ?`, scope.Source, scope.RepositoryID, scope.WorkflowID, repo.GarmID, limit+1)
		if err != nil {
			return err
		}
		var keys []string
		for rows.Next() {
			var key string
			if err := rows.Scan(&key); err != nil {
				rows.Close()
				return err
			}
			keys = append(keys, key)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(keys) > limit {
			limited = true
			keys = keys[:limit]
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
			if ok, err = readDirJob(tx, key, "completed", &completed); err != nil {
				return err
			} else if ok {
				if fact.Job != completed.Job || fact.RunnerID != completed.RunnerID || fact.OriginalSHA != completed.OriginalSHA || !fact.StartedAt.Equal(completed.StartedAt) {
					return ErrGuardedDirLifecycle
				}
				fact = completed
			}
			if fact.ObservedAt.After(through) || fact.ObservedAt.Before(through.Add(-30*24*time.Hour)) {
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
			row := DirJobHistoryRow{Job: fact.Job, ObservedAt: fact.ObservedAt, StartedAt: fact.StartedAt, CompletedAt: fact.CompletedAt, RunnerID: fact.RunnerID, Host: a.Host, Conclusion: fact.Conclusion, Resources: plan.Request.Resources}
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
