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
	Preparations *[]FleetPreparation     `json:"dir_preparations,omitempty"`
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
	RepositoryID string            `json:"repository_id"`
	Operation    string            `json:"reservation_operation,omitempty"`
	Epoch        string            `json:"lane_epoch,omitempty"`
	Allocation   string            `json:"allocation_sha256,omitempty"`
	Stage        string            `json:"observed_stage,omitempty"`
	Original     string            `json:"original_sha256,omitempty"`
	RunnerID     string            `json:"runner_id,omitempty"`
	RunID        string            `json:"run_id,omitempty"`
	Attempt      string            `json:"attempt,omitempty"`
	Cancelled    bool              `json:"cancelled,omitempty"`
	StockRequest string            `json:"stock_request_key,omitempty"`
	Size         *Resources        `json:"size,omitempty"`
	Host         string            `json:"host"`
	Pool         string            `json:"pool"`
	JobID        string            `json:"job_id"`
	WorkflowID   string            `json:"workflow_id"`
	RequestKey   string            `json:"request_key"`
	State        string            `json:"state"`
	Release      *FleetLaneRelease `json:"release,omitempty"`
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
		query := "SELECT host,pool,repository_numeric_id,workflow_job_id,workflow_definition_id,request_key,state,NULL,NULL,NULL FROM guarded_dir_lane_reservations ORDER BY rowid DESC LIMIT 20"
		if sizes, err := liveLaneSizes(tx); err == nil {
			view.LiveSizes = sizes
			query = `SELECT r.host,r.pool,r.repository_numeric_id,r.workflow_job_id,r.workflow_definition_id,r.request_key,r.state,s.cpu,s.ram,s.disk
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
			var repository, job, workflow int64
			var cpu, ram, disk sql.NullInt64
			if rows.Scan(&lane.Host, &lane.Pool, &repository, &job, &workflow, &lane.RequestKey, &lane.State, &cpu, &ram, &disk) != nil || repository <= 0 || job <= 0 || workflow <= 0 || !nonZeroDigest(lane.RequestKey) {
				return view
			}
			if cpu.Valid && ram.Valid && disk.Valid {
				lane.Size = &Resources{CPU: cpu.Int64, RAM: ram.Int64, Disk: disk.Int64, Runners: 1}
			}
			lane.RepositoryID = strconv.FormatInt(repository, 10)
			lane.JobID = strconv.FormatInt(job, 10)
			lane.WorkflowID = strconv.FormatInt(workflow, 10)
			lanes = append(lanes, lane)
		}
		if rows.Err() != nil {
			return view
		}
	}
	for i := range lanes {
		observeLaneProgress(tx, &lanes[i])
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
	if active && snapshot.FleetSummary != nil {
		snapshot.FleetSummary.Preparations = s.fleetPreparations(tx, snapshot)
	}
	if !active {
		snapshot.HostRunnerStates = hostRunnerStates(*snapshot, released, nil)
	} else if states, err := readGuardedDirRunnerStates(tx); err == nil {
		snapshot.HostRunnerStates = hostRunnerStates(*snapshot, released, states)
	}
}

// FleetPreparation is a breakdown of the reserved slots already in Allocated.
// A confirmed original remains visible through policy changes. A pending
// preparation or withdrawal supplies no evidence of usable capacity.
type FleetPreparation struct {
	Pool              string    `json:"pool"`
	Host              string    `json:"host"`
	Profile           string    `json:"profile"`
	Size              Resources `json:"size"`
	Desired           int64     `json:"desired"`
	Effective         int64     `json:"effective"`
	Confirmed         int64     `json:"confirmed"`
	Held              int64     `json:"held"`
	State             string    `json:"state"`
	Reason            string    `json:"reason"`
	WarmIdle          int64     `json:"desired_registered_idle"`
	EffectiveWarmIdle int64     `json:"effective_registered_idle"`
}

func (s *SQLiteStore) fleetPreparations(tx *sql.Tx, snapshot *SQLiteSnapshot) *[]FleetPreparation {
	act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
	if err != nil {
		return nil
	}
	rows, err := readDirPreparations(tx)
	if err != nil {
		return nil
	}
	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return nil
	}
	byPool := map[string]DirPreparation{}
	for _, row := range rows {
		b, ok := act.Spec.CommissionedBirthScope(row.Pool)
		if !ok || !row.matches(act, auth, b) {
			row.State = "unknown"
		}
		byPool[row.Pool] = row
	}
	// Unavailable profile evidence blocks a positive effective target. Keep
	// the original charges visible even if the profile no longer resolves.
	var shared *sharedAdmission
	if len(act.Spec.DirPreparationKeys) > 0 && !auth.GrantsPaused && snapshot.Ready && sqliteObservationsFresh(snapshot.Config, s.now()) {
		shared, err = s.readSharedAdmission(tx, policy, snapshot.Allocated)
		if err != nil {
			shared = nil
		}
	}
	result := []FleetPreparation{}
	for _, repo := range policy.Repositories {
		for _, pool := range repo.Pools {
			row, held := byPool[pool.ID]
			if !act.Spec.GuardsDirPool(pool.ID) && !held {
				continue
			}
			result = append(result, preparationSummary(snapshot, act.Spec, shared, pool, row))
			delete(byPool, pool.ID)
		}
	}
	for _, row := range rows {
		if row, remaining := byPool[row.Pool]; remaining {
			result = append(result, preparationSummary(snapshot, act.Spec, shared, BrokerPoolPolicy{ID: row.Pool}, row))
		}
	}
	return &result
}

func preparationSummary(snapshot *SQLiteSnapshot, spec Tier1ActivationSpec, shared *sharedAdmission, pool BrokerPoolPolicy, row DirPreparation) FleetPreparation {
	b, _ := spec.CommissionedBirthScope(pool.ID)
	out := FleetPreparation{Pool: pool.ID, Host: b.Scope.Host, Profile: b.SizeProfile, Size: b.Resources, Desired: pool.MinPrepared, WarmIdle: pool.WarmIdle, State: "none"}
	if row.State != "" {
		out.Host, out.Profile, out.Size, out.State = row.Host, row.Profile, row.Size, row.State
		if row.State == "prepared" {
			out.Confirmed = 1
		} else {
			out.Held = 1
		}
	}
	cfg, a := snapshot.Config, snapshot.Allocated
	host := cfg.Hosts[out.Host]
	switch {
	case row.State == "unknown":
		out.Reason = "unknown"
	case !spec.CanPrepareDirPool(pool.ID):
		out.Reason = "uncommissioned"
	case pool.MinPrepared == 0:
		out.Reason = "target_zero"
	case row.State == "withdrawing":
		out.Reason = "withdrawing"
	case host.Mode == "draining" || host.Mode == "disabled":
		out.Reason = host.Mode
	case !snapshot.Ready || snapshot.GuardedInventoryHold != "" || !host.Healthy || shared == nil:
		out.Reason = "evidence_unavailable"
	case shared.accounting(pool.ID).Resources != out.Size || shared.accounting(pool.ID).SizeProfile != out.Profile || out.Host != b.Scope.Host:
		out.Reason = "profile_mismatch"
	case heavyCharge(host, out.Size) > 0 && a.Heavy[out.Host] > host.FairUse.HeavyMax:
		out.Reason = "host_heavy_limit"
	case row.State != "":
		// Existing charges are included in the ledger totals. Check for
		// lowered ceilings with a zero increment, never a second original.
		if !fits(a.Global, Resources{}, cfg.Global) || !fits(a.Hosts[out.Host], Resources{}, host.Budget) || !fits(a.Pools[out.Pool], Resources{}, cfg.Pools[out.Pool].Budget) {
			out.Reason = "placement_budget"
		} else if !shared.permitsGroup(out.Pool, out.Host, a, Resources{}) {
			out.Reason = "group_budget"
		} else if !shared.permitsCharge(out.Pool, out.Size, 0, a.Pools[out.Pool].Runners) {
			out.Reason = "repository_or_pool_limit"
		} else {
			out.Effective, out.Reason = 1, row.State
		}
	case a.Pools[out.Pool].Runners > 0:
		out.Reason = "lane_occupied"
	default:
		if err := pendingBirthCapacity(DirLaneReservation{Host: out.Host, Pool: out.Pool}, out.Size, cfg, a, shared); err != nil {
			out.Reason = err.Error()
		} else {
			out.Effective, out.Reason = 1, "awaiting_preparation"
		}
	}
	return out
}
