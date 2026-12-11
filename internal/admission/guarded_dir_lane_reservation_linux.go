//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrDirLaneCapacityHeld reports that another lane already holds the shared
// group slot. The writer maps it to a distinct refusal so provisioners
// surface capacity_in_flight instead of a generic failure.
var ErrDirLaneCapacityHeld = errors.New("guarded dir lane capacity held by another lane")

// DirLaneReservation is the writer-owned durable claim of one shared group
// slot for one lane. It binds the exact lane, its epoch and the admitted
// work (numeric repository and workflow identity) BEFORE any allocation,
// enrollment or attach runs, and it transfers to the placement charge
// without double-counting when the lane's grant is issued.
type DirLaneReservation struct {
	LaneID               string `json:"lane_id"`
	Controller           string `json:"controller"`
	GroupID              string `json:"group_id"`
	Host                 string `json:"host"`
	Epoch                uint64 `json:"epoch"`
	RepositoryNumericID  int64  `json:"repository_numeric_id"`
	WorkflowDefinitionID int64  `json:"workflow_definition_id"`
	WorkflowJobID        int64  `json:"workflow_job_id"`
	Pool                 string `json:"pool,omitempty"`
	RequestKey           string `json:"request_key,omitempty"`
	State                string `json:"state,omitempty"`
	Generation           uint64 `json:"generation,omitempty"`
	Sequence             int64  `json:"sequence,omitempty"`
}

func (r DirLaneReservation) Valid() bool {
	return nonZeroDigest(r.LaneID) && r.Controller != "" && validLaneGroupID(r.GroupID) && r.Host != "" &&
		r.Epoch >= 1 && r.RepositoryNumericID > 0 && r.WorkflowDefinitionID > 0 && r.WorkflowJobID > 0
}

// validLaneGroupID accepts the canonical 36-char lowercase UUID form used
// for group identifiers across the ledger.
func validLaneGroupID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (r DirLaneReservation) sameWork(other DirLaneReservation) bool {
	return r.Controller == other.Controller && r.GroupID == other.GroupID && r.Host == other.Host &&
		r.Epoch == other.Epoch && r.RepositoryNumericID == other.RepositoryNumericID &&
		r.WorkflowDefinitionID == other.WorkflowDefinitionID && r.WorkflowJobID == other.WorkflowJobID
}

const dirLaneReservationTable = `CREATE TABLE guarded_dir_lane_reservations (
 lane_id TEXT PRIMARY KEY NOT NULL,
 controller TEXT NOT NULL, group_id TEXT NOT NULL, host TEXT NOT NULL,
 epoch INTEGER NOT NULL CHECK(epoch>=1),
 repository_numeric_id INTEGER NOT NULL CHECK(repository_numeric_id>0),
 workflow_definition_id INTEGER NOT NULL CHECK(workflow_definition_id>0),
 workflow_job_id INTEGER NOT NULL CHECK(workflow_job_id>0),
 pool TEXT NOT NULL DEFAULT '', request_key TEXT NOT NULL DEFAULT '',
 state TEXT NOT NULL CHECK(state IN ('reserved','consumed','released')),
 generation INTEGER NOT NULL,
 recorded_seq INTEGER NOT NULL
) STRICT`

// One ACTIVE reservation per group: the partial unique index makes the
// winner-take-all claim atomic inside the same BEGIN IMMEDIATE transaction
// that records it, against the same ledger that placement charges.
const dirLaneReservationIndex = `CREATE UNIQUE INDEX dir_lane_one_active_per_group ON guarded_dir_lane_reservations(group_id) WHERE state='reserved'`

func initDirLaneReservations(tx *sql.Tx) error {
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE name='guarded_dir_lane_reservations' AND type='table'").Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		if _, err := tx.Exec(dirLaneReservationTable); err != nil {
			return err
		}
	} else {
		var exact string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name='guarded_dir_lane_reservations' AND type='table'").Scan(&exact) != nil || exact != dirLaneReservationTable {
			return ErrGuardedDirLifecycle
		}
	}
	// Partial unique indexes are recorded with NULL sql in sqlite_schema, so
	// the index is created idempotently instead of exact-verified. It is what
	// makes the winner-take-all claim atomic in one transaction.
	_, err := tx.Exec("CREATE UNIQUE INDEX IF NOT EXISTS dir_lane_one_active_per_group ON guarded_dir_lane_reservations(group_id) WHERE state='reserved'")
	return err
}

func scanDirLaneReservation(row interface{ Scan(...any) error }) (DirLaneReservation, error) {
	var r DirLaneReservation
	err := row.Scan(&r.LaneID, &r.Controller, &r.GroupID, &r.Host, &r.Epoch,
		&r.RepositoryNumericID, &r.WorkflowDefinitionID, &r.WorkflowJobID, &r.Pool, &r.RequestKey, &r.State, &r.Generation, &r.Sequence)
	return r, err
}

const dirLaneReservationCols = "lane_id, controller, group_id, host, epoch, repository_numeric_id, workflow_definition_id, workflow_job_id, pool, request_key, state, generation, recorded_seq"

// ReserveDirLane atomically claims the shared group slot for one lane. A
// retry by the same lane with the same epoch and admitted work recovers the
// original reservation (lost acknowledgement); the same lane id bound to
// different work is a stale-ownership conflict; a second lane for the group
// is refused by the unique index in the same transaction.
func (s *SQLiteStore) ReserveDirLane(ctx context.Context, env Tier1WriterEnvelope, in DirLaneReservation) (DirLaneReservation, bool, int64, error) {
	var out DirLaneReservation
	if env.Role != Tier1RoleOwner || !in.Valid() {
		return out, false, 0, fmt.Errorf("lane reserve invalid input (role=%s valid=%v): %w", env.Role, in.Valid(), ErrGuardedDirLifecycle)
	}
	env.OpKind = "reserve_guarded_dir_lane"
	raw, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if err := initDirLaneReservations(tx); err != nil {
			return nil, fmt.Errorf("lane reserve init: %w", err)
		}
		row, err := scanDirLaneReservation(tx.QueryRow("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE lane_id=?", in.LaneID))
		switch {
		case err == nil:
			if !row.sameWork(in) || row.State != "reserved" {
				return nil, fmt.Errorf("lane reserve stale: %w", ErrGuardedDirLifecycle)
			}
			return json.Marshal(row)
		case !errors.Is(err, sql.ErrNoRows):
			return nil, fmt.Errorf("lane reserve scan: %w", err)
		}
		if _, err := tx.Exec("INSERT INTO guarded_dir_lane_reservations ("+dirLaneReservationCols+") VALUES(?,?,?,?,?,?,?,?,?,?,'reserved',?,0)",
			in.LaneID, in.Controller, in.GroupID, in.Host, in.Epoch, in.RepositoryNumericID,
			in.WorkflowDefinitionID, in.WorkflowJobID, in.Pool, in.RequestKey, auth.Generation); err != nil {
			if strings.Contains(err.Error(), "UNIQUE constraint failed") {
				return nil, ErrDirLaneCapacityHeld
			}
			return nil, err
		}
		in.State, in.Generation = "reserved", auth.Generation
		return json.Marshal(in)
	})
	if err != nil {
		return DirLaneReservation{}, false, 0, err
	}
	if json.Unmarshal(raw, &out) != nil {
		return DirLaneReservation{}, false, 0, ErrUncertain
	}
	return out, replay, seq, nil
}

// ReleaseDirLane frees the shared group slot. Only the owning lane id can
// release its reservation; a reservation already transferred to a placement
// charge (or released) never frees capacity through this path, so ambiguous
// retirement cannot free the slot. Releasing a nonexistent lane is an
// idempotent success (lost acknowledgement on release).
func (s *SQLiteStore) ReleaseDirLane(ctx context.Context, env Tier1WriterEnvelope, laneID string) (bool, int64, error) {
	if env.Role != Tier1RoleOwner || !nonZeroDigest(laneID) {
		return false, 0, ErrGuardedDirLifecycle
	}
	env.OpKind = "release_guarded_dir_lane"
	_, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if err := initDirLaneReservations(tx); err != nil {
			return nil, err
		}
		row, err := scanDirLaneReservation(tx.QueryRow("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE lane_id=?", laneID))
		if errors.Is(err, sql.ErrNoRows) {
			return json.Marshal(struct{}{})
		}
		if err != nil {
			return nil, err
		}
		if row.State != "reserved" {
			return nil, ErrGuardedDirLifecycle
		}
		if _, err := tx.Exec("UPDATE guarded_dir_lane_reservations SET state='released' WHERE lane_id=?", laneID); err != nil {
			return nil, err
		}
		return json.Marshal(struct{}{})
	})
	return replay, seq, err
}

// consumeDirLaneReservation transfers the slot from the in-flight lane
// reservation to the placement charge in the SAME transaction that issues
// the grant, so the group slot is occupied exactly once across reserve,
// transfer and release. It no-ops when the table does not exist yet.
func consumeDirLaneReservation(tx *sql.Tx, groupID, host string) error {
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE name='guarded_dir_lane_reservations'").Scan(&count); err != nil || count == 0 {
		return nil
	}
	_, err := tx.Exec("UPDATE guarded_dir_lane_reservations SET state='consumed' WHERE group_id=? AND host=? AND state='reserved'", groupID, host)
	return err
}

// ReadDirLaneReservations returns the active lane reservations for one group
// (reserved and consumed rows). Provisioners read it to classify holds; the
// atomic claim always happens in ReserveDirLane.
func (s *SQLiteStore) ReadDirLaneReservations(ctx context.Context, groupID string) ([]DirLaneReservation, error) {
	var out []DirLaneReservation
	if s == nil || ctx == nil || ctx.Err() != nil || groupID == "" {
		return nil, ErrGuardedDirLifecycle
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := initDirLaneReservations(tx); err != nil {
		return nil, err
	}
	rows, err := tx.Query("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE group_id=? ORDER BY rowid", groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanDirLaneReservation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
