package admission

import (
	"context"
	"database/sql"
	"time"
)

// ReportingSample is a single read-only ledger snapshot for reporting. The
// refusal journal retains distinct requests and is not a cumulative counter.
type ReportingSample struct {
	At              time.Time `json:"at"`
	Admitted        int64     `json:"admitted"`
	Refused         *int64    `json:"refused,omitempty"`
	Charged         Resources `json:"charged"`
	Held            int64     `json:"held"`
	Recovery        int64     `json:"recovery"`
	Reconciliations int64     `json:"reconciliations"`
	Conflicts       int64     `json:"conflicts"`
}

func (s *SQLiteStore) ReadReportingSample(ctx context.Context) (ReportingSample, error) {
	var sample ReportingSample
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		sample.At = s.now().UTC()
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE kind='guarded_dir_lane_reserved'),
   count(*) FILTER(WHERE kind='reconciliation_completed'),
   count(*) FILTER(WHERE kind='reconciliation_incarnation_conflict')
   FROM audit WHERE kind IN ('guarded_dir_lane_reserved','reconciliation_completed','reconciliation_incarnation_conflict')`).Scan(&sample.Admitted, &sample.Reconciliations, &sample.Conflicts); err != nil {
			return err
		}
		if exists, err := laneWaitCatalog.check(tx, false); err != nil {
			return err
		} else if exists {
			var n int64
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM guarded_dir_lane_waits w JOIN tier1_writer_authority a ON a.generation=w.generation
   WHERE observed_at BETWEEN ? AND ?`, sample.At.Add(-24*time.Hour).Unix(), sample.At.Unix()).Scan(&n); err != nil {
				return err
			}
			sample.Refused = &n
		}
		view := OutstandingView{ObservedAt: sample.At}
		rows, err := outstandingRows(tx, &view)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if !accumulate(&sample.Charged, r.Size) {
				return ErrDenied
			}
			if r.State == "failed" || r.State == "unknown" || r.State == "orphan" {
				sample.Held += r.Size.Runners
			}
			switch r.Condition {
			case "ownership", "missing", "conflict", "retiring":
				sample.Recovery++
			}
		}
		return ctx.Err()
	})
	return sample, err
}
