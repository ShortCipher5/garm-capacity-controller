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
			PlacementHold:      "exact_job_assignment_and_commissioned_dir_owner_required",
			NextOperatorAction: "Keep dir placement paused. Resolve the stock job assignment contract and commission independent owner and storage custody.",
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
	for i := range pools {
		row := &pools[i]
		held := &row.HeldOriginals
		err := tx.QueryRow(`
WITH originals AS (
 SELECT
   EXISTS(SELECT 1 FROM guarded_dir_identity_events e WHERE e.request_key=c.request_key AND e.event='pre_start') AS has_create,
   EXISTS(SELECT 1 FROM guarded_dir_identity_events e WHERE e.request_key=c.request_key AND e.event='started') AS has_start,
   EXISTS(SELECT 1 FROM guarded_dir_identity_events e WHERE e.request_key=c.request_key AND e.event='delete') AS has_delete
 FROM guarded_dir_charges c JOIN reservations r ON r.request_key=c.request_key
 WHERE r.pool=? AND NOT EXISTS(SELECT 1 FROM releases rel WHERE rel.request_key=c.request_key)
)
SELECT count(*) FILTER (WHERE NOT has_create),
       count(*) FILTER (WHERE has_create AND NOT has_start),
       count(*) FILTER (WHERE has_start AND NOT has_delete),
       count(*) FILTER (WHERE has_delete) FROM originals`, row.PoolID).
			Scan(&held.CreateUnresolved, &held.StartUnresolved, &held.ExecutionOrDrainHeld, &held.ReleaseProofPending)
		if err != nil {
			return nil, err
		}
		if *held != (GuardedDirHeldOriginals{}) {
			row.NextOperatorAction = "Preserve the original charges and journals. Reconcile retained owner and independent storage evidence before resuming placement."
		}
	}
	return pools, nil
}
