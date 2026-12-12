package admission

import (
	"database/sql"
	"encoding/json"
	"strconv"
	"time"
)

// The overview shares the transaction that totals charged capacity. Omitted
// sections indicate unavailable evidence, including an older ledger format.
type FleetSummary struct {
	LiveSizes    *[]FleetLaneSize        `json:"live_lane_sizes,omitempty"`
	Repositories int                     `json:"policy_repositories"`
	Groups       int                     `json:"scaling_groups"`
	Waits        *[]FleetLaneWait        `json:"recent_waits,omitempty"`
	RecentLanes  *[]FleetLaneObservation `json:"recent_lanes,omitempty"`
}

// Group by the original dimensions. Editing the profile catalog must never
// change the size displayed for a retained allocation.
type FleetLaneSize struct {
	Host     string    `json:"host"`
	Size     Resources `json:"size"`
	Reserved int64     `json:"reserved"`
	Consumed int64     `json:"consumed"`
}

type FleetLaneObservation struct {
	Size       *Resources        `json:"size,omitempty"`
	Host       string            `json:"host"`
	Pool       string            `json:"pool"`
	JobID      string            `json:"job_id"`
	WorkflowID string            `json:"workflow_id"`
	RequestKey string            `json:"request_key"`
	State      string            `json:"state"`
	Release    *FleetLaneRelease `json:"release,omitempty"`
}

// FleetLaneRelease links the staged request to the stock request that actually
// consumed the grant. Only public identifiers and the terminal checkpoint are
// projected from the retained receipt.
type FleetLaneRelease struct {
	StockRequest string    `json:"stock_request_key"`
	Original     string    `json:"original_sha256"`
	Allocation   string    `json:"allocation_sha256"`
	ReleaseID    string    `json:"release_id"`
	Receipt      string    `json:"receipt_sha256"`
	Checkpoint   string    `json:"checkpoint_sha256"`
	At           time.Time `json:"released_at"`
}

func fleetLaneRelease(tx *sql.Tx, lane FleetLaneObservation) *FleetLaneRelease {
	var out FleetLaneRelease
	err := tx.QueryRow(`SELECT c.request_key,c.allocation_sha FROM guarded_dir_grant_links l
		JOIN guarded_dir_charges c ON c.allocation_sha=l.allocation_sha WHERE l.request_key=?`, lane.RequestKey).Scan(&out.StockRequest, &out.Allocation)
	if err != nil {
		return nil
	}
	var proof dirReleaseRecord
	released, err := releaseRecord(tx, out.StockRequest)
	if err != nil || readDirEvent(tx, out.StockRequest, "release", &proof) != nil || released.Request != proof.Request ||
		proof.Request.Host != lane.Host || proof.Request.Pool != lane.Pool || proof.Request.Key != out.StockRequest ||
		proof.Original.PreStart.Allocation.RequestKey != lane.RequestKey || proof.Original.PreStart.Allocation.Digest() != out.Allocation {
		return nil
	}
	raw, err := json.Marshal(proof)
	if err != nil || evidenceDigest(raw) != released.AbsenceDigest || !nonZeroDigest(proof.ReleaseKey) || !nonZeroDigest(proof.Checkpoint.CheckpointSHA256) {
		return nil
	}
	out.Original = proof.Original.Digest()
	out.ReleaseID, out.Receipt, out.Checkpoint, out.At = proof.ReleaseKey, released.AbsenceDigest, proof.Checkpoint.CheckpointSHA256, released.ReleasedAt
	return &out
}

func liveLaneSizes(tx *sql.Tx) (*[]FleetLaneSize, error) {
	rows, err := tx.Query(`SELECT r.host,s.cpu,s.ram,s.disk,s.runners,
		sum(r.state='reserved'),sum(r.state='consumed')
		FROM guarded_dir_lane_reservations r LEFT JOIN guarded_dir_lane_resources s ON s.lane_id=r.lane_id
		WHERE r.state IN ('reserved','consumed')
		GROUP BY r.host,s.cpu,s.ram,s.disk,s.runners ORDER BY r.host,s.cpu,s.ram,s.disk`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FleetLaneSize{}
	for rows.Next() {
		var row FleetLaneSize
		if err := rows.Scan(&row.Host, &row.Size.CPU, &row.Size.RAM, &row.Size.Disk, &row.Size.Runners, &row.Reserved, &row.Consumed); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &out, nil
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
		query := "SELECT host,pool,workflow_job_id,workflow_definition_id,request_key,state,NULL,NULL,NULL FROM guarded_dir_lane_reservations ORDER BY rowid DESC LIMIT 20"
		if sizes, err := liveLaneSizes(tx); err == nil {
			view.LiveSizes = sizes
			query = `SELECT r.host,r.pool,r.workflow_job_id,r.workflow_definition_id,r.request_key,r.state,s.cpu,s.ram,s.disk
				FROM guarded_dir_lane_reservations r LEFT JOIN guarded_dir_lane_resources s ON s.lane_id=r.lane_id
				ORDER BY r.rowid DESC LIMIT 20`
		}
		rows, err := tx.Query(query)
		if err != nil {
			return view
		}
		defer rows.Close()
		for rows.Next() {
			var lane FleetLaneObservation
			var job, workflow int64
			var cpu, ram, disk sql.NullInt64
			if rows.Scan(&lane.Host, &lane.Pool, &job, &workflow, &lane.RequestKey, &lane.State, &cpu, &ram, &disk) != nil || job <= 0 || workflow <= 0 || !nonZeroDigest(lane.RequestKey) {
				return view
			}
			if cpu.Valid && ram.Valid && disk.Valid {
				lane.Size = &Resources{CPU: cpu.Int64, RAM: ram.Int64, Disk: disk.Int64, Runners: 1}
			}
			lane.JobID = strconv.FormatInt(job, 10)
			lane.WorkflowID = strconv.FormatInt(workflow, 10)
			lanes = append(lanes, lane)
		}
		if rows.Err() != nil {
			return view
		}
	}
	for i := range lanes {
		if lanes[i].State == "released" {
			lanes[i].Release = fleetLaneRelease(tx, lanes[i])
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
