package admission

import (
	"database/sql"
	"strconv"
	"time"
)

// The overview shares the transaction that totals charged capacity. Omitted
// sections indicate unavailable evidence, including an older ledger format.
type FleetSummary struct {
	Repositories int                     `json:"policy_repositories"`
	Groups       int                     `json:"scaling_groups"`
	Waits        *[]FleetLaneWait        `json:"recent_waits,omitempty"`
	RecentLanes  *[]FleetLaneObservation `json:"recent_lanes,omitempty"`
}

type FleetLaneObservation struct {
	Host       string `json:"host"`
	Pool       string `json:"pool"`
	JobID      string `json:"job_id"`
	WorkflowID string `json:"workflow_id"`
	RequestKey string `json:"request_key"`
	State      string `json:"state"`
}

func fleetSummary(tx *sql.Tx, active bool, now time.Time) *FleetSummary {
	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return nil
	}
	view := &FleetSummary{Repositories: len(policy.Repositories), Groups: len(policy.Groups)}
	if !active {
		return view
	}
	exists, err := dirLaneTableExists(tx)
	if err != nil {
		return view
	}
	lanes := []FleetLaneObservation{}
	if exists {
		rows, err := tx.Query("SELECT host,pool,workflow_job_id,workflow_definition_id,request_key,state FROM guarded_dir_lane_reservations ORDER BY rowid DESC LIMIT 20")
		if err != nil {
			return view
		}
		defer rows.Close()
		for rows.Next() {
			var lane FleetLaneObservation
			var job, workflow int64
			if rows.Scan(&lane.Host, &lane.Pool, &job, &workflow, &lane.RequestKey, &lane.State) != nil || job <= 0 || workflow <= 0 || !nonZeroDigest(lane.RequestKey) {
				return view
			}
			lane.JobID = strconv.FormatInt(job, 10)
			lane.WorkflowID = strconv.FormatInt(workflow, 10)
			lanes = append(lanes, lane)
		}
		if rows.Err() != nil {
			return view
		}
	}
	view.Waits, _ = readFleetLaneWaits(tx, exists, now)
	view.RecentLanes = &lanes
	return view
}

func (s *SQLiteStore) populateFleetSnapshot(tx *sql.Tx, snapshot *SQLiteSnapshot, released map[string]bool) {
	active := s.ActiveTier1WriterBound()
	snapshot.FleetSummary = fleetSummary(tx, active, s.now())
	if !active {
		snapshot.HostRunnerStates = hostRunnerStates(*snapshot, released, nil)
	} else if states, err := readGuardedDirRunnerStates(tx); err == nil {
		snapshot.HostRunnerStates = hostRunnerStates(*snapshot, released, states)
	}
}
