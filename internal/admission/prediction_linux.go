package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"
)

// PredictionLease is an expiring planning hint, never a capacity grant.
type PredictionLease struct {
	Approval          string
	Binding           string
	Generation        uint64
	Pool              string
	Workflow          int64
	Revision          int64
	Profile           int64
	Peak, From, Until time.Time
}

func (p PredictionLease) id() string {
	return fleetHash([]any{"peak/v1", p.Generation, p.Pool, p.Workflow, p.Peak})
}

type PredictionVote struct {
	Lead       int64     `json:"lead_seconds"`
	Generation uint64    `json:"generation"`
	Action     string    `json:"action"`
	Operation  string    `json:"operation"`
	Binding    string    `json:"binding"`
	Until      time.Time `json:"until,omitzero"`
	At         time.Time `json:"at"`
}
type PreparationOutcome struct {
	ID                string
	State             string
	Started, Finished time.Time
	Job, Workflow     int64
	Predicted         bool
	Size              Resources
}

func predictionVote(tx *sql.Tx) (PredictionVote, error) {
	var vote PredictionVote
	exists, e := operatorJournal.check(tx, false)
	if e != nil || !exists {
		return vote, e
	}
	var b []byte
	e = tx.QueryRow("SELECT document FROM operator_journal WHERE kind='prediction' ORDER BY seq DESC LIMIT 1").Scan(&b)
	if e == sql.ErrNoRows {
		return vote, nil
	}
	if e != nil || json.Unmarshal(b, &vote) != nil {
		return vote, ErrDenied
	}
	return vote, nil
}
func (s *SQLiteStore) VotePrediction(ctx context.Context, leaf string, head int64, v PredictionVote) error {
	env := Tier1WriterEnvelope{Role: Tier1RoleOperator, Generation: v.Generation, OperationID: v.Operation, OpKind: "prediction", RequestDigest: fleetHash(v), CallerFingerprint: leaf, RequireSequence: true, ExpectedSequence: head}
	_, _, _, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, a Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		now := s.now().UTC()
		if v.Action == "approve" {
			if t, err := latestTrial(tx); err != nil || t.Open() {
				return nil, ErrDenied
			}
		}
		if v.Action != "stop" && (v.Action != "approve" || !nonZeroDigest(v.Binding) || !now.Before(v.Until) || v.Until.After(now.Add(7*24*time.Hour))) {
			return nil, ErrDenied
		}
		v.At = now
		_, err := appendOperator(tx, now, auth.Generation, v.Operation, leaf, "prediction", "preparation", v.Binding, v)
		return []byte("{}"), err
	})
	s.prediction.Store(nil)
	return err
}
func (s *SQLiteStore) SetPrediction(p *PredictionLease) { s.prediction.Store(p) }
func (s *SQLiteStore) PredictionHistory(ctx context.Context, pool string) (PredictionVote, []PreparationOutcome, bool, error) {
	var vote PredictionVote
	var history []PreparationOutcome
	var eligible bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil {
			return err
		}
		eligible = act.Spec.CanPrepareDirPool(pool)
		if vote, err = predictionVote(tx); err != nil {
			return err
		}
		exists, err := prepCatalog.check(tx, false)
		if err != nil || !exists {
			return err
		}
		var hasLane bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='guarded_dir_lane_reservations')").Scan(&hasLane) != nil {
			return ErrDenied
		}
		if !hasLane {
			return nil
		}
		rows, err := tx.QueryContext(ctx, `SELECT p.id,p.payload,p.digest,a.recorded_at,b.recorded_at,
 coalesce(l.workflow_job_id,0),coalesce(l.workflow_definition_id,0)
 FROM dir_preparations p JOIN audit a ON a.request_key=p.id AND a.kind='dir_preparation_preparing'
 JOIN audit b ON b.sequence=p.seq AND b.request_key=p.id
 LEFT JOIN guarded_dir_lane_reservations l ON l.request_key=p.request_key AND p.state='transferred'
 WHERE p.pool=? ORDER BY p.seq DESC LIMIT 128`, pool)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x PreparationOutcome
			var r DirPreparation
			var raw []byte
			var digest, at, end string
			if rows.Scan(&x.ID, &raw, &digest, &at, &end, &x.Job, &x.Workflow) != nil || evidenceDigest(raw) != digest || json.Unmarshal(raw, &r) != nil || r.ID != x.ID {
				return ErrDenied
			}
			x.Predicted = r.Prediction != ""
			x.Size = r.Size
			x.State = r.State
			x.Started, err = time.Parse(time.RFC3339Nano, at)
			if err != nil {
				return err
			}
			if r.State == "released" || r.State == "transferred" {
				x.Finished, err = time.Parse(time.RFC3339Nano, end)
				if err != nil {
					return err
				}
			}
			history = append(history, x)
		}
		return rows.Err()
	})
	return vote, history, eligible, err
}

// The worker can only propose one commissioned pool with no fixed standby.
// The allocator independently repeats stock selection and the transaction
// repeats eligibility, the durable operator decision and the time fence.
func (s *SQLiteStore) predictionTarget(tx *sql.Tx, p *BrokerPolicy, allowed []int64, create bool) *PredictionLease {
	l := s.prediction.Load()
	now := s.now()
	if l == nil || now.Before(l.From) || !now.Before(l.Until) || p.Revision != l.Revision || create && (!now.Before(l.Peak) || !slices.Contains(allowed, l.Workflow)) {
		return nil
	}
	vote, err := predictionVote(tx)
	if err != nil || vote.Generation != l.Generation || vote.Operation != l.Approval || vote.Action != "approve" || vote.Binding != l.Binding || now.Before(vote.At) || !now.Before(vote.Until) {
		return nil
	}
	profiles, e := sqliteBrokerPoolProfiles(tx)
	if e != nil || profiles[l.Pool].Sequence != l.Profile {
		return nil
	}
	if exists, e := prepCatalog.check(tx, false); e != nil {
		return nil
	} else if exists {
		var state string
		e = tx.QueryRow("SELECT state FROM dir_preparations WHERE id=?", l.id()).Scan(&state)
		if e != sql.ErrNoRows && (e != nil || create || state != "preparing" && state != "prepared") {
			return nil
		}
	}
	for _, r := range p.Repositories {
		for i, x := range r.Pools {
			if r.MaxRunners > 0 && x.ID == l.Pool && x.MaxRunners > 0 && x.MinPrepared == 0 && x.WarmIdle == 0 {
				r.Pools[i].MinPrepared = 1
				return l
			}
		}
	}
	return nil
}
