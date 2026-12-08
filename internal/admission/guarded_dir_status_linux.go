//go:build linux

package admission

import (
	"database/sql"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// GuardedDirPoolStatus shows sealed backend routing and retained accounting.
// It does not attest current custody, runner state or physical disk headroom.
type GuardedDirPoolStatus struct {
	PoolID              string                  `json:"pool_id"`
	RepositoryID        string                  `json:"repository_id"`
	Host                string                  `json:"host"`
	GroupID             string                  `json:"group_id"`
	StorageBackend      string                  `json:"storage_backend"`
	WriteEligibility    string                  `json:"write_eligibility"`
	PlacementHold       string                  `json:"placement_hold"`
	NextOperatorAction  string                  `json:"next_operator_action"`
	PoolCharged         Resources               `json:"pool_charged"`
	GroupChargedRunners *int64                  `json:"group_charged_runners,omitempty"`
	HeldOriginals       GuardedDirHeldOriginals `json:"held_originals"`
}

// GuardedDirHeldOriginals counts the last retained lifecycle record of each
// unreleased original. A recorded phase is historical, never a release signal.
type GuardedDirHeldOriginals struct {
	CreateUnresolved     int64 `json:"create_unresolved"`
	StartUnresolved      int64 `json:"start_unresolved"`
	ExecutionOrDrainHeld int64 `json:"execution_or_drain_held"`
	ReleaseProofPending  int64 `json:"release_proof_pending"`
	AssignmentUnobserved int64 `json:"assignment_unobserved,omitempty"`
	JobCompletionPending int64 `json:"job_completion_pending,omitempty"`
	IntakeClosurePending int64 `json:"intake_closure_pending,omitempty"`
	StopOutcomeHeld      int64 `json:"stop_outcome_held,omitempty"`
	DeleteOutcomeHeld    int64 `json:"delete_outcome_held,omitempty"`
	AssignmentConflict   int64 `json:"assignment_conflict,omitempty"`
}

func readGuardedDirPoolStatus(tx *sql.Tx, spec Tier1ActivationSpec, charges Allocations, groups map[string]int64) ([]GuardedDirPoolStatus, error) {
	var pools []GuardedDirPoolStatus
	for _, scope := range spec.Scopes {
		if scope.StorageBackend != nativeidentity.DirStorageBackend {
			continue
		}
		row := GuardedDirPoolStatus{
			PoolID: scope.PoolID, RepositoryID: scope.RepositoryID, Host: scope.Host, GroupID: scope.GroupID,
			StorageBackend: scope.StorageBackend, WriteEligibility: "held",
			PlacementHold:      "commissioned_dir_owner_and_lifecycle_dispatch_required",
			NextOperatorAction: "Keep dir placement paused. Commission original owner, intake closure and independent storage custody for the dir route.",
			PoolCharged:        charges.Pools[scope.PoolID],
		}
		if runners, found := groups[scope.GroupID]; found {
			row.GroupChargedRunners = &runners
		}
		pools = append(pools, row)
	}
	if len(pools) == 0 {
		return nil, nil
	}

	var installed bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='guarded_dir_charges')").Scan(&installed); err != nil || !installed {
		return pools, err
	}
	var stock, jobs bool
	if err := tx.QueryRow(`SELECT
 EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='guarded_dir_stock_origins'),
 EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='guarded_dir_job_events')`).Scan(&stock, &jobs); err != nil {
		return nil, err
	}
	for i := range pools {
		row := &pools[i]
		held := &row.HeldOriginals
		err := tx.QueryRow(`
WITH originals AS (
 SELECT
   EXISTS(SELECT 1 FROM guarded_dir_identity_events e WHERE e.request_key=c.request_key AND e.event='pre_start') AS has_create,
   EXISTS(SELECT 1 FROM guarded_dir_identity_events e WHERE e.request_key=c.request_key AND e.event='started') AS has_start,
   EXISTS(SELECT 1 FROM guarded_dir_identity_events e WHERE e.request_key=c.request_key AND e.event='delete') AS has_delete,
   EXISTS(SELECT 1 FROM audit a WHERE a.request_key=c.request_key AND a.kind='dir_original_stop_claim_issued') AS has_stop_claim,
   EXISTS(SELECT 1 FROM audit a WHERE a.request_key=c.request_key AND a.kind='dir_original_delete_claim_issued') AS has_delete_claim
 FROM guarded_dir_charges c JOIN reservations r ON r.request_key=c.request_key
 WHERE r.pool=? AND NOT EXISTS(SELECT 1 FROM releases rel WHERE rel.request_key=c.request_key)
)
SELECT count(*) FILTER (WHERE NOT has_create),
       count(*) FILTER (WHERE has_create AND NOT has_start),
       count(*) FILTER (WHERE has_start AND NOT has_delete),
       count(*) FILTER (WHERE has_delete),
       count(*) FILTER (WHERE has_start AND has_stop_claim AND NOT has_delete_claim AND NOT has_delete),
       count(*) FILTER (WHERE has_start AND has_delete_claim AND NOT has_delete) FROM originals`, row.PoolID).
			Scan(&held.CreateUnresolved, &held.StartUnresolved, &held.ExecutionOrDrainHeld, &held.ReleaseProofPending, &held.StopOutcomeHeld, &held.DeleteOutcomeHeld)
		if err != nil {
			return nil, err
		}
		if *held != (GuardedDirHeldOriginals{}) {
			row.NextOperatorAction = "Preserve the original charges and journals. Reconcile retained owner and independent storage evidence before resuming placement."
		}
		if stock && held.ExecutionOrDrainHeld != 0 {
			if err := readGuardedDirJobHolds(tx, row, jobs); err != nil {
				return nil, err
			}
		}
		switch {
		case held.ReleaseProofPending > 0:
			row.NextOperatorAction = "Read back the original process record and independently retained storage retirement receipt."
		case held.DeleteOutcomeHeld > 0:
			row.NextOperatorAction = "Recover the exact original DELETE and retained kernel termination evidence. Keep the charge."
		case held.StopOutcomeHeld > 0:
			row.NextOperatorAction = "Recover the original STOP operation and positive PID namespace termination before DELETE."
		}
	}
	return pools, nil
}

func readGuardedDirJobHolds(tx *sql.Tx, row *GuardedDirPoolStatus, jobs bool) error {
	const original = `
FROM guarded_dir_stock_origins s JOIN reservations r ON r.request_key=s.request_key
 WHERE r.pool=? AND EXISTS(SELECT 1 FROM guarded_dir_identity_events e WHERE e.request_key=s.request_key AND e.event='started')
 AND NOT EXISTS(SELECT 1 FROM guarded_dir_identity_events e WHERE e.request_key=s.request_key AND e.event='delete')
 AND NOT EXISTS(SELECT 1 FROM releases rel WHERE rel.request_key=s.request_key)`
	held := &row.HeldOriginals
	if !jobs {
		if err := tx.QueryRow("SELECT count(*) "+original, row.PoolID).Scan(&held.AssignmentUnobserved); err != nil {
			return err
		}
	} else if err := tx.QueryRow(`
WITH staged AS (
 SELECT
   EXISTS(SELECT 1 FROM guarded_dir_job_events j WHERE j.request_key=s.request_key AND j.kind='assigned') AS assigned,
   EXISTS(SELECT 1 FROM guarded_dir_job_events j WHERE j.request_key=s.request_key AND j.kind='completed') AS completed,
   EXISTS(SELECT 1 FROM guarded_dir_job_events j WHERE j.request_key=s.request_key AND j.kind='conflict') AS conflict
`+original+`)
SELECT count(*) FILTER (WHERE NOT assigned AND NOT conflict),
       count(*) FILTER (WHERE assigned AND NOT completed AND NOT conflict),
       count(*) FILTER (WHERE completed AND NOT conflict),
       count(*) FILTER (WHERE conflict) FROM staged`, row.PoolID).
		Scan(&held.AssignmentUnobserved, &held.JobCompletionPending, &held.IntakeClosurePending, &held.AssignmentConflict); err != nil {
		return err
	}
	switch {
	case held.AssignmentConflict > 0:
		row.NextOperatorAction = "Preserve the original. Examine conflicting authenticated GitHub job facts for its numeric runner."
	case held.AssignmentUnobserved > 0:
		row.NextOperatorAction = "Reconcile the GitHub assignment for the exact original runner. Keep the charge held."
	case held.JobCompletionPending > 0:
		row.NextOperatorAction = "Wait for authenticated completion of the original runner's exact job attempt."
	case held.IntakeClosurePending > 0:
		row.NextOperatorAction = "Obtain positive closure of intake for the original runner before retirement."
	}
	return nil
}
