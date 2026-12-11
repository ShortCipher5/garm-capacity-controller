package admission

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// Queue feedback records a refused request by an authenticated provisioner.
// Neither admission nor retirement reads this table.
type laneWaitReason string

func (r laneWaitReason) Error() string { return string(r) }
func (r laneWaitReason) Unwrap() error { return ErrDirLaneCapacityHeld }

const laneWaitTable = `CREATE TABLE guarded_dir_lane_waits (
 request_key TEXT PRIMARY KEY, operation_id TEXT NOT NULL, generation INTEGER NOT NULL,
 host TEXT NOT NULL, pool TEXT NOT NULL, repository_id INTEGER NOT NULL,
 workflow_id INTEGER NOT NULL, job_id INTEGER NOT NULL, reason TEXT NOT NULL,
 observed_at INTEGER NOT NULL) STRICT`

var laneWaitCatalog = observationCatalog{"guarded_dir_lane_waits", []string{laneWaitTable}}

type FleetLaneWait struct {
	RequestKey   string    `json:"request_key"`
	OperationID  string    `json:"operation_id"`
	Host         string    `json:"host"`
	Pool         string    `json:"pool"`
	RepositoryID string    `json:"repository_id"`
	WorkflowID   string    `json:"workflow_id"`
	JobID        string    `json:"job_id"`
	Reason       string    `json:"reason"`
	ObservedAt   time.Time `json:"observed_at"`
}

func (s *SQLiteStore) observeDirLaneWait(ctx context.Context, env Tier1WriterEnvelope, in DirLaneReservation, refusal error) {
	var reason laneWaitReason
	if !errors.As(refusal, &reason) {
		return
	}
	// An observation failure must not change the original authoritative refusal.
	_ = s.observationTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != env.Generation || !act.Spec.AuthorizesLanePeer(in.Host, in.Pool, env.CallerFingerprint) {
			return ErrGuardedDirLifecycle
		}
		if _, err := laneWaitCatalog.check(tx, true); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO guarded_dir_lane_waits
		 VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(request_key) DO UPDATE SET
		 operation_id=excluded.operation_id, reason=excluded.reason, observed_at=excluded.observed_at
		 WHERE generation=excluded.generation AND host=excluded.host AND pool=excluded.pool
		 AND repository_id=excluded.repository_id AND workflow_id=excluded.workflow_id AND job_id=excluded.job_id
		 AND (reason!=excluded.reason OR observed_at+60<=excluded.observed_at)`,
			in.RequestKey, env.OperationID, env.Generation, in.Host, in.Pool, in.RepositoryNumericID,
			in.WorkflowDefinitionID, in.WorkflowJobID, reason, s.now().Unix()); err != nil {
			return err
		}
		_, err = tx.Exec(`DELETE FROM guarded_dir_lane_waits WHERE rowid IN
		   (SELECT rowid FROM guarded_dir_lane_waits ORDER BY observed_at DESC, rowid DESC LIMIT -1 OFFSET 128)`)
		return err
	})
}

func readFleetLaneWaits(tx *sql.Tx, hasReservations bool, now time.Time) (*[]FleetLaneWait, error) {
	out := []FleetLaneWait{}
	if exists, err := laneWaitCatalog.check(tx, false); err != nil || !exists {
		return &out, err
	}
	query := `SELECT w.request_key,w.operation_id,w.host,w.pool,w.repository_id,w.workflow_id,w.job_id,w.reason,w.observed_at
		FROM guarded_dir_lane_waits w JOIN tier1_writer_authority a ON a.generation=w.generation WHERE w.observed_at BETWEEN ? AND ?`
	if hasReservations {
		query += ` AND NOT EXISTS (SELECT 1 FROM guarded_dir_lane_reservations r
		 WHERE r.repository_numeric_id=w.repository_id AND r.workflow_job_id=w.job_id)`
	}
	rows, err := tx.Query(query+" ORDER BY w.observed_at DESC,w.rowid DESC LIMIT 20", now.Add(-24*time.Hour).Unix(), now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var w FleetLaneWait
		var repo, workflow, job, observed int64
		if err := rows.Scan(&w.RequestKey, &w.OperationID, &w.Host, &w.Pool, &repo, &workflow, &job, &w.Reason, &observed); err != nil {
			return nil, err
		}
		w.RepositoryID = strconv.FormatInt(repo, 10)
		w.WorkflowID = strconv.FormatInt(workflow, 10)
		w.JobID = strconv.FormatInt(job, 10)
		w.ObservedAt = time.Unix(observed, 0).UTC()
		out = append(out, w)
	}
	return &out, rows.Err()
}
