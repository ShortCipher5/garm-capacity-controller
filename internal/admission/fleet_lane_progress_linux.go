package admission

import (
	"database/sql"
	"encoding/json"
	"strconv"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// The deterministic ID is a lookup key only. Show it as a committed operation
// only when the retained response identifies this particular original.
func reservationOperation(tx *sql.Tx, r DirLaneReservation) string {
	id := evidenceDigest([]byte("garm-dir-lane-reserve/v1\x00" + r.LaneID))
	for _, table := range []string{"tier1_writer_operations", birthLaneOperations.table} {
		var raw, hash string
		if tx.QueryRow("SELECT response_json,response_hash FROM "+table+" WHERE operation_id=? AND generation=? AND audit_sequence=? AND state='committed' AND op_kind='reserve_guarded_dir_lane'", id, r.Generation, r.Sequence).Scan(&raw, &hash) != nil {
			continue
		}
		var held DirLaneReservation
		if hash == evidenceDigest([]byte(raw)) && json.Unmarshal([]byte(raw), &held) == nil && held.State == "reserved" && held.Generation == r.Generation && held.Sequence == r.Sequence && held.LaneID == r.LaneID && held.sameWork(r) {
			return id
		}
	}
	return ""
}

// Read from the same snapshot as the charge. A missing join never produces
// a claim about cancellation, absence, or successful retirement.
func observeLaneProgress(tx *sql.Tx, lane *FleetLaneObservation) {
	r, err := scanDirLaneReservation(tx.QueryRow("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE request_key=?", lane.RequestKey))
	if err != nil || !r.Valid() || r.Host != lane.Host || r.Pool != lane.Pool || r.State != lane.State || strconv.FormatInt(r.WorkflowJobID, 10) != lane.JobID || !nativeAuditMatches(tx, r.Sequence, "guarded_dir_lane_reserved", r.LaneID) {
		return
	}
	if strconv.FormatInt(r.RepositoryNumericID, 10) != lane.RepositoryID || strconv.FormatInt(r.WorkflowDefinitionID, 10) != lane.WorkflowID {
		lane.Stage = "conflict"
		return
	}
	lane.Epoch = strconv.FormatUint(r.Epoch, 10)
	lane.Operation = reservationOperation(tx, r)
	if r.State == "reserved" {
		lane.Stage = "reserved"
		return
	}
	var stock, allocation string
	err = tx.QueryRow(`SELECT l.allocation_sha,coalesce(c.request_key,'') FROM guarded_dir_grant_links l
 LEFT JOIN guarded_dir_charges c USING(allocation_sha) WHERE l.request_key=?`, lane.RequestKey).Scan(&allocation, &stock)
	if err != nil || !nonZeroDigest(allocation) {
		return
	}
	lane.Stage, lane.Allocation = "grant", allocation
	if !nonZeroDigest(stock) {
		return
	}
	lane.Stage, lane.StockRequest = "create", stock
	var original nativeidentity.DirIncarnation
	if readDirEvent(tx, stock, "started", &original) != nil || !original.Valid() {
		return
	}
	a := original.PreStart.Allocation
	if a.Digest() != allocation || a.RequestKey != r.RequestKey || a.Host != r.Host || a.GARMPoolID != r.Pool || a.Controller != r.Controller || a.GroupID != r.GroupID {
		lane.Stage = "conflict"
		return
	}
	lane.Stage, lane.Original = "started", original.Digest()
	var assignment, completed, conflict guardedDirJobFact
	// The job table is created lazily on the first observation. Distinguish
	// no observations from an unreadable record in an existing table.
	var exists bool
	if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='guarded_dir_job_events')").Scan(&exists) != nil {
		lane.Stage = "unavailable"
		return
	}
	if !exists {
		return
	}
	if seen, e := readDirJob(tx, stock, "conflict", &conflict); e != nil {
		lane.Stage = "unavailable"
		return
	} else if seen {
		lane.Stage = "conflict"
		return
	}
	ok, err := readDirJob(tx, stock, "assigned", &assignment)
	finished, completionErr := readDirJob(tx, stock, "completed", &completed)
	if err != nil || completionErr != nil {
		lane.Stage = "unavailable"
		return
	}
	if !ok {
		if finished {
			lane.Stage = "conflict"
		}
		return
	}
	attempt := assignment.Job.Attempt
	claim, err := guardedDirJobStartClaimAt(tx, stock)
	if err != nil {
		lane.Stage = "unavailable"
		return
	}
	if assignment.OriginalSHA != lane.Original || assignment.RunnerID <= 0 || assignment.Job.JobID != r.WorkflowJobID ||
		attempt.RepositoryID != r.RepositoryNumericID || attempt.WorkflowID != r.WorkflowDefinitionID || attempt.Attempt <= 0 || attempt.RunID <= 0 ||
		assignment.StartedAt.Before(claim) || assignment.ObservedAt.Before(assignment.StartedAt) {
		lane.Stage = "conflict"
		return
	}
	lane.Stage, lane.RunnerID = "assigned", strconv.FormatInt(assignment.RunnerID, 10)
	lane.RunID, lane.Attempt = strconv.FormatInt(attempt.RunID, 10), strconv.FormatInt(attempt.Attempt, 10)
	if finished {
		if completed.Job != assignment.Job || completed.RunnerID != assignment.RunnerID || completed.OriginalSHA != lane.Original ||
			completed.CompletedAt.IsZero() || !completed.StartedAt.Equal(assignment.StartedAt) ||
			completed.CompletedAt.Before(completed.StartedAt) || completed.ObservedAt.Before(completed.CompletedAt) || completed.Conclusion == "" {
			lane.Stage = "conflict"
			return
		}
		lane.Stage = "completed"
		lane.Cancelled = completed.Conclusion == "cancelled"
	}
}
