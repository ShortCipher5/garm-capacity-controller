package admission

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// The caller supplies either a complete attempt identity or a request digest.
// Neither a runner name nor current routing can identify historical work.
type OperationTrace struct {
	Job                                 cihealth.JobKey
	Request, Lane, Host, Pool, Original string
	Size                                Resources
	Runner                              int64
	ReadAt                              time.Time
	Points                              []TracePoint
	Conflict, Limited                   bool
}
type TracePoint struct {
	At      time.Time
	Kind    string
	Context bool
}

func (s *SQLiteStore) ReadOperationTrace(ctx context.Context, job cihealth.JobKey, request string) (OperationTrace, error) {
	out := OperationTrace{Job: job}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var jobs, links, lanes bool
		if err := tx.QueryRowContext(ctx, `SELECT
   EXISTS(SELECT 1 FROM sqlite_schema WHERE name='guarded_dir_job_events'),
   EXISTS(SELECT 1 FROM sqlite_schema WHERE name='guarded_dir_grant_links'),
   EXISTS(SELECT 1 FROM sqlite_schema WHERE name='guarded_dir_lane_reservations')`).Scan(&jobs, &links, &lanes); err != nil {
			return err
		}
		out.ReadAt = s.now().UTC()
		err := func() error {
			if request == "" {
				if !jobs {
					return nil
				}
				a := job.Attempt
				var count int
				if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(request_key),'') FROM guarded_dir_job_events WHERE kind='assigned'
   AND json_extract(payload,'$.job.Attempt.Source')=? AND json_extract(payload,'$.job.Attempt.RepositoryID')=?
   AND json_extract(payload,'$.job.Attempt.WorkflowID')=? AND json_extract(payload,'$.job.Attempt.RunID')=?
   AND json_extract(payload,'$.job.Attempt.Attempt')=? AND json_extract(payload,'$.job.JobID')=?`,
					a.Source, a.RepositoryID, a.WorkflowID, a.RunID, a.Attempt, job.JobID).Scan(&count, &request); err != nil {
					return err
				}
				if count != 1 {
					out.Conflict = count > 1
					return nil
				}
			} else if !nonZeroDigest(request) || job.JobID != 0 {
				return ErrOutstandingQuery
			}
			if links {
				var stock, lane string
				var linked int
				err := tx.QueryRowContext(ctx, `SELECT coalesce(c.request_key,''),l.request_key,count(*) OVER() FROM guarded_dir_grant_links l
    LEFT JOIN guarded_dir_charges c USING(allocation_sha) WHERE l.request_key=? OR c.request_key=? OR l.allocation_sha=?`, request, request, request).Scan(&stock, &lane, &linked)
				if err == nil {
					if linked != 1 {
						out.Conflict = true
						return nil
					}
					out.Request, out.Lane = stock, lane
				} else if !errors.Is(err, sql.ErrNoRows) {
					return err
				}
			}
			if lanes {
				lane := out.Lane
				if lane == "" {
					lane = request
				}
				var at string
				var repo, wf, id int64
				err := tx.QueryRowContext(ctx, `SELECT r.request_key,r.host,r.pool,r.repository_numeric_id,r.workflow_definition_id,r.workflow_job_id,a.recorded_at,
    coalesce(s.cpu,0),coalesce(s.ram,0),coalesce(s.disk,0),coalesce(s.runners,0)
    FROM guarded_dir_lane_reservations r JOIN audit a ON a.sequence=r.recorded_seq AND a.request_key=r.lane_id AND a.kind='guarded_dir_lane_reserved'
    LEFT JOIN guarded_dir_lane_resources s ON s.lane_id=r.lane_id WHERE r.request_key=?`, lane).Scan(&out.Lane, &out.Host, &out.Pool, &repo, &wf, &id, &at, &out.Size.CPU, &out.Size.RAM, &out.Size.Disk, &out.Size.Runners)
				if err == nil {
					when, err := time.Parse(time.RFC3339Nano, at)
					if err != nil {
						return err
					}
					defer func() {
						j := out.Job
						other := j.JobID != 0 && (j.JobID != id || j.Attempt.RepositoryID != repo || j.Attempt.WorkflowID != wf)
						out.Points = append(out.Points, TracePoint{when, "reserved", other})
					}()
				} else if !errors.Is(err, sql.ErrNoRows) {
					return err
				}
			}
			if out.Request == "" && out.Lane == "" {
				// Resolve opaque references without returning private legacy keys.
				var raw string
				err := tx.QueryRowContext(ctx, "SELECT request_key,host,pool,cpu,ram,disk,runners,created_at FROM reservations WHERE request_key=?", request).Scan(&out.Request, &out.Host, &out.Pool, &out.Size.CPU, &out.Size.RAM, &out.Size.Disk, &out.Size.Runners, &raw)
				if err == nil {
					at, err := time.Parse(time.RFC3339Nano, raw)
					if err != nil {
						return err
					}
					out.Points = append(out.Points, TracePoint{at, "reserved", false})
				} else if !errors.Is(err, sql.ErrNoRows) {
					return err
				} else {
					rs, err := sqliteReservations(tx)
					if err != nil {
						return err
					}
					for key, r := range rs {
						if chargeReference("reservation", key) == request {
							out.Request, out.Host, out.Pool, out.Size = request, r.Request.Host, r.Request.Pool, r.Request.Resources
							out.Points = append(out.Points, TracePoint{r.CreatedAt, "reserved", false})
							return nil
						}
					}
				}
			}
			stock := out.Request
			if stock == "" {
				return nil
			}
			times, err := dirAuditTimings(ctx, tx, []string{stock}, out.ReadAt)
			if err != nil {
				return err
			}
			points := times[stock].timeline()
			for _, p := range times[stock] {
				if p.at.IsZero() {
					out.Conflict = true
				}
			}
			var original nativeidentity.DirIncarnation
			if links && readDirEvent(tx, stock, "started", &original) == nil && original.Valid() {
				a := original.PreStart.Allocation
				plan, err := executionPlanRecord(tx, stock)
				if err != nil {
					return err
				}
				if a.Host != plan.Request.Host || a.GARMPoolID != plan.Request.Pool || out.Lane != "" && (out.Lane != a.RequestKey || out.Host != "" && (a.Host != out.Host || a.GARMPoolID != out.Pool)) {
					out.Conflict = true
					return nil
				}
				out.Host, out.Pool, out.Size, out.Original = a.Host, a.GARMPoolID, plan.Request.Resources, original.Digest()
				origin, err := readDirStockOrigin(tx, stock, a)
				if err != nil {
					return err
				}
				out.Runner = origin.Runner.RunnerID
				var assignedAt time.Time
				if jobs {
					var first, last, conflict guardedDirJobFact
					bad, err := readDirJob(tx, stock, "conflict", &conflict)
					if err != nil {
						return err
					}
					assigned, err := readDirJob(tx, stock, "assigned", &first)
					if err != nil {
						return err
					}
					done, err := readDirJob(tx, stock, "completed", &last)
					if err != nil {
						return err
					}
					out.Conflict = out.Conflict || bad || done && !assigned || assigned && (first.OriginalSHA != out.Original || first.RunnerID != out.Runner || job.JobID != 0 && first.Job != job || first.StartedAt.IsZero() || first.ObservedAt.Before(first.StartedAt)) ||
						done && (last.Job != first.Job || last.OriginalSHA != out.Original || last.RunnerID != first.RunnerID || !last.StartedAt.Equal(first.StartedAt) || last.CompletedAt.Before(last.StartedAt) || last.ObservedAt.Before(last.CompletedAt))
					if assigned && !out.Conflict && job.JobID == 0 {
						var count int
						if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM guarded_dir_job_events WHERE kind='assigned' AND json_extract(payload,'$.job')=(SELECT json_extract(payload,'$.job') FROM guarded_dir_job_events WHERE kind='assigned' AND request_key=?)`, stock).Scan(&count); err != nil {
							return err
						}
						out.Conflict = count != 1
					}
					if assigned && !out.Conflict {
						assignedAt, out.Job = first.ObservedAt, first.Job
						points["execution_started"] = first.StartedAt
						if done {
							points["completed"] = last.CompletedAt
						}
					}
				}
				points = dirJobTimeline(tx, plan.Request, original, out.ReadAt, assignedAt, origin.Runner.ObservedAt, points)
			} else {
				delete(points, "released")
				if job.JobID != 0 {
					out.Conflict = true
				}
			}
			for kind, at := range points {
				out.Points = append(out.Points, TracePoint{at, kind, false})
			}
			return nil
		}()
		if err != nil {
			return err
		}
		if out.Request != "" || out.Lane != "" {
			var at string
			if links {
				err := tx.QueryRowContext(ctx, `SELECT a.recorded_at FROM broker_grants g JOIN broker_grant_batches b USING(batch_id)
    JOIN audit a ON a.sequence=b.sequence AND a.kind='broker_grants_issued' AND a.request_key=b.batch_id
    JOIN guarded_dir_grant_links l USING(grant_id) WHERE l.request_key=?`, out.Lane).Scan(&at)
				if err == nil {
					t, e := time.Parse(time.RFC3339Nano, at)
					if e != nil {
						return e
					}
					out.Points = append(out.Points, TracePoint{t, "grant_issued", false})
				} else if !errors.Is(err, sql.ErrNoRows) {
					return err
				}
			}
		}
		rows, err := tx.QueryContext(ctx, "SELECT kind,recorded_at FROM audit WHERE kind IN ('advisory_broker_policy_replaced','admin_policy_change','reconciliation_started','reconciliation_completed','reconciliation_incarnation_conflict') ORDER BY sequence DESC LIMIT 129")
		if err != nil {
			return err
		}
		defer rows.Close()
		for n := 0; rows.Next(); n++ {
			if n >= 128 {
				out.Limited = true
				break
			}
			var k, at string
			if err := rows.Scan(&k, &at); err != nil {
				return err
			}
			t, err := time.Parse(time.RFC3339Nano, at)
			if err != nil {
				return err
			}
			out.Points = append(out.Points, TracePoint{t, k, true})
		}
		return rows.Err()
	})
	if err != nil {
		return OperationTrace{}, err
	}
	sort.Slice(out.Points, func(i, j int) bool { return out.Points[i].At.Before(out.Points[j].At) })
	return out, nil
}
