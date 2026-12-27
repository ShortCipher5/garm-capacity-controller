//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// ErrDirLaneCapacityHeld reports that another lane already holds the shared
// group slot. The writer maps it to a distinct refusal so provisioners
// surface capacity_in_flight instead of a generic failure.
var ErrDirLaneUpgradeRequired = errors.New("active legacy lane lacks its original pool, request key or immutable size; reconcile before replenishment")

var ErrDirLaneCapacityHeld = errors.New("guarded dir lane capacity held by another lane")

// DirLaneReservation is the writer-owned durable claim of one shared group
// slot for one lane. It binds the exact lane, its epoch and the admitted
// work (numeric repository and workflow identity) BEFORE any allocation,
// enrollment or attach runs, and it transfers to the placement charge
// without double-counting when the lane's grant is issued.
type DirLaneReservation struct {
	PreparationID string `json:"preparation_id,omitempty"`
	BackingDigest string `json:"backing_digest,omitempty"`
	// FrozenDiskMiB comes from the recorded resource charge on an authenticated
	// status read. The host platform verifies it before preparing storage.
	FrozenDiskMiB        int64  `json:"frozen_disk_mib,omitempty"`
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
	return nonZeroDigest(r.LaneID) && r.Controller != "" && routeUUID(r.GroupID) && r.Host != "" &&
		routeUUID(r.Pool) && nonZeroDigest(r.RequestKey) && r.Epoch >= 1 && r.RepositoryNumericID > 0 && r.WorkflowDefinitionID > 0 && r.WorkflowJobID > 0
}

func (r DirLaneReservation) sameWork(other DirLaneReservation) bool {
	return r.Controller == other.Controller && r.GroupID == other.GroupID && r.Host == other.Host &&
		r.Pool == other.Pool && r.RequestKey == other.RequestKey && r.Epoch == other.Epoch && r.RepositoryNumericID == other.RepositoryNumericID &&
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

// Previous releases serialized an entire group of hosts. Retain the exact DDL so its replacement can be verified during upgrade.
const legacyDirLaneGroupIndex = `CREATE UNIQUE INDEX dir_lane_one_active_per_group ON guarded_dir_lane_reservations(group_id) WHERE state='reserved'`

const dirLaneHostIndex = `CREATE UNIQUE INDEX dir_lane_one_live_per_host ON guarded_dir_lane_reservations(host) WHERE state IN ('reserved','consumed')`

// Deliberately keep the catalog name. A writer expecting the host-only
// definition must fail its exact DDL check on a concurrent ledger.
const dirLanePoolIndex = `CREATE UNIQUE INDEX dir_lane_one_live_per_host ON guarded_dir_lane_reservations(host,pool) WHERE state IN ('reserved','consumed')`

const dirLaneResourceTable = `CREATE TABLE guarded_dir_lane_resources (
 lane_id TEXT PRIMARY KEY NOT NULL REFERENCES guarded_dir_lane_reservations(lane_id),
 cpu INTEGER NOT NULL CHECK(cpu>0), ram INTEGER NOT NULL CHECK(ram>0),
 disk INTEGER NOT NULL CHECK(disk>0), runners INTEGER NOT NULL CHECK(runners=1)
) STRICT`

// An old live row cannot be assigned the current profile size or a request
// key inferred from the journal. Detect it before changing any old index or
// claiming capacity. Historical released rows remain readable.
func verifyDirLaneUpgrade(tx *sql.Tx) error {
	var active, sizes bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM guarded_dir_lane_reservations WHERE state!='released')").Scan(&active); err != nil || !active {
		return err
	}
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='guarded_dir_lane_resources' AND type='table')").Scan(&sizes); err != nil {
		return err
	}
	if !sizes {
		return ErrDirLaneUpgradeRequired
	}
	var unbound bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM guarded_dir_lane_reservations r
		LEFT JOIN guarded_dir_lane_resources s ON s.lane_id=r.lane_id
		WHERE r.state!='released' AND (r.pool='' OR r.request_key='' OR s.lane_id IS NULL))`).Scan(&unbound)
	if err != nil {
		return err
	}
	if unbound {
		return ErrDirLaneUpgradeRequired
	}
	return nil
}

func initDirLaneReservations(tx *sql.Tx, concurrent bool) error {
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
	if err := verifyDirLaneUpgrade(tx); err != nil {
		return err
	}
	var ddl string
	err := tx.QueryRow("SELECT sql FROM sqlite_schema WHERE name='dir_lane_one_active_per_group'").Scan(&ddl)
	switch {
	case err == nil:
		if ddl != legacyDirLaneGroupIndex {
			return ErrGuardedDirLifecycle
		}
		if _, err := tx.Exec("DROP INDEX dir_lane_one_active_per_group"); err != nil {
			return err
		}
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	// The activation is immutable. Never convert an existing host index
	// based on the current budget or the number of enrolled pools.
	liveIndex := dirLaneHostIndex
	if concurrent {
		liveIndex = dirLanePoolIndex
	}
	if _, err = tx.Exec(strings.Replace(liveIndex, "CREATE UNIQUE INDEX", "CREATE UNIQUE INDEX IF NOT EXISTS", 1)); err != nil {
		return err
	}
	if tx.QueryRow("SELECT sql FROM sqlite_schema WHERE name='dir_lane_one_live_per_host'").Scan(&ddl) != nil || ddl != liveIndex {
		return ErrGuardedDirLifecycle
	}
	if _, err := tx.Exec(strings.Replace(dirLaneResourceTable, "CREATE TABLE", "CREATE TABLE IF NOT EXISTS", 1)); err != nil {
		return err
	}
	if tx.QueryRow("SELECT sql FROM sqlite_schema WHERE name='guarded_dir_lane_resources'").Scan(&ddl) != nil || ddl != dirLaneResourceTable {
		return ErrGuardedDirLifecycle
	}
	return nil
}

func scanDirLaneReservation(row interface{ Scan(...any) error }) (DirLaneReservation, error) {
	var r DirLaneReservation
	err := row.Scan(&r.LaneID, &r.Controller, &r.GroupID, &r.Host, &r.Epoch,
		&r.RepositoryNumericID, &r.WorkflowDefinitionID, &r.WorkflowJobID, &r.Pool, &r.RequestKey, &r.State, &r.Generation, &r.Sequence)
	return r, err
}

const dirLaneReservationCols = "lane_id, controller, group_id, host, epoch, repository_numeric_id, workflow_definition_id, workflow_job_id, pool, request_key, state, generation, recorded_seq"

// DiskChargeCoversBacking compares the reserved MiB with the physical bytes
// allocated for an entire guarded backing file. Round up without overflow.
func DiskChargeCoversBacking(diskMiB int64, backingBytes uint64) bool {
	return diskMiB > 0 && backingBytes > 0 && uint64(diskMiB) >= 1+(backingBytes-1)/(1<<20)
}

// DirLaneJobCheck returns a nonzero expiry only for a complete, authenticated
// queue observation. False with no expiry always means unknown evidence.
type DirLaneJobCheck func(Tier1BirthScope, DirLaneReservation, time.Time) (time.Time, bool)

type DirLanePlanFence struct {
	Lending              LendingFence
	PreparationWorkflows []int64
	// PendingJob checks the writer-fetched stock queue and GitHub parent run.
	// It performs no external I/O while the transaction holds the writer lock.
	PendingJob       DirLaneJobCheck
	PendingOwnership stockidentity.Observation
	PendingHost      dircommission.Observation
	BackingBytes     uint64
	Until            time.Time
	WaitOnly         bool
}

// ReserveDirLane atomically claims the shared group slot for one lane. A
// retry by the same lane with the same epoch and admitted work recovers the
// original reservation (lost acknowledgement); the same lane id bound to
// different work is a stale-ownership conflict. An independent host may stage
// another eligible job only when its full profile fits all shared budgets.
func (s *SQLiteStore) ReserveDirLane(ctx context.Context, env Tier1WriterEnvelope, in DirLaneReservation, plans ...DirLanePlanFence) (DirLaneReservation, bool, int64, error) {
	var out DirLaneReservation
	if (env.Role != Tier1RoleOwner && env.Role != Tier1RoleBirth) || !in.Valid() || in.FrozenDiskMiB != 0 || in.PreparationID != "" || in.BackingDigest != "" {
		return out, false, 0, fmt.Errorf("lane reserve invalid input (role=%s valid=%v): %w", env.Role, in.Valid(), ErrGuardedDirLifecycle)
	}
	env.OpKind = "reserve_guarded_dir_lane"
	var birthExpiry time.Time
	loan := new(lendingCheck)
	if len(plans) == 1 {
		loan.proof = plans[0].Lending
	}
	checkPlan := func() error {
		if loan.loan != nil && !s.now().Before(loan.proof.Until) {
			return ErrBrokerConflict
		}
		if !birthExpiry.IsZero() && !s.now().Before(birthExpiry) {
			return ErrGuardedDirLifecycle
		}
		if len(plans) > 0 && !plans[0].Until.IsZero() && !s.now().Before(plans[0].Until) {
			return ErrBrokerConflict
		}
		return nil
	}
	raw, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if !act.Spec.AuthorizesLanePeer(in.Host, in.Pool, env.CallerFingerprint) || in.Controller != act.Spec.ControllerID {
			return nil, ErrGuardedDirLifecycle
		}
		b, pending := act.Spec.PendingBirthScope(in.Pool)
		if pending || act.Spec.ConcurrentDirPools {
			if !pending {
				b, _ = act.Spec.CommissionedBirthScope(in.Pool)
			}
			if env.Role != Tier1RoleBirth || !env.RequireSequence || len(plans) != 1 || plans[0].Until.IsZero() ||
				b.BirthClientLeaf != env.CallerFingerprint || b.Scope.Host != in.Host || b.Scope.GroupID != in.GroupID ||
				b.Scope.RepositoryNumericID != in.RepositoryNumericID || plans[0].BackingBytes == 0 ||
				pending && !pendingBirthEvidence(b, in, plans[0], s.now()) {
				return nil, ErrGuardedDirLifecycle
			}
			if plans[0].PendingJob == nil || act.Spec.ConcurrentDirPools && !in.matchesConcurrentIdentity(plans[0].WaitOnly) {
				return nil, ErrGuardedDirLifecycle
			}
			queueExpiry, ok := plans[0].PendingJob(b, in, s.now())
			if !ok && queueExpiry.After(s.now()) {
				birthExpiry = queueExpiry
				return nil, errLaneDemandExcluded
			}
			if !ok || !queueExpiry.After(s.now()) {
				return nil, ErrGuardedDirLifecycle
			}
			birthExpiry = queueExpiry
			if pending {
				for _, observed := range []time.Time{plans[0].PendingHost.ObservedAt(), plans[0].PendingOwnership.ObservedAt()} {
					if expiry := observed.Add(15 * time.Second); expiry.Before(birthExpiry) {
						birthExpiry = expiry
					}
				}
			}
		}
		if err := checkPlan(); err != nil {
			return nil, err
		}
		if err := initDirLaneReservations(tx, act.Spec.ConcurrentDirPools); err != nil {
			return nil, fmt.Errorf("lane reserve init: %w", err)
		}
		checkBacking := func(size Resources) error {
			if len(plans) > 0 && plans[0].BackingBytes > 0 && !DiskChargeCoversBacking(size.Disk, plans[0].BackingBytes) {
				return laneWaitReason("profile_disk_below_backing")
			}
			return nil
		}
		if len(plans) > 0 && plans[0].WaitOnly {
			var size Resources
			if err := s.checkDirLaneCapacity(tx, act, auth, env.CallerFingerprint, in, s.now(), &size, "", loan); err != nil {
				return nil, err
			}
			if err := checkBacking(size); err != nil {
				return nil, err
			}
			var occupied bool
			if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM guarded_dir_lane_reservations WHERE host=? AND (NOT ? OR pool=?) AND state IN ('reserved','consumed'))", in.Host, act.Spec.ConcurrentDirPools, in.Pool).Scan(&occupied); err != nil {
				return nil, err
			}
			if occupied {
				return nil, laneWaitReason("lane_occupied")
			}
			return nil, ErrDirLaneCapacityHeld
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
		// Reprice the exact prepared original under the same writer lock.
		// Any failed check rolls the transfer back with the reservation.
		prep, err := activePreparation(tx, in.Pool)
		if err != nil {
			return nil, err
		}
		if prep.ID != "" {
			if prep.State != "prepared" || !prep.matches(act, auth, b) || prep.RequestKey != in.RequestKey {
				return nil, ErrDirLaneCapacityHeld
			}
			if err := prep.advance(tx, "transferred", nil, s.now()); err != nil {
				return nil, err
			}
		}
		var size Resources
		if err := s.checkDirLaneCapacity(tx, act, auth, env.CallerFingerprint, in, s.now(), &size, prep.Profile, loan); err != nil {
			return nil, err
		}
		if err := checkBacking(size); err != nil {
			return nil, err
		}
		if prep.ID != "" && size != prep.Size {
			return nil, ErrDenied
		}
		// Reject skipped epochs before recording a charge or allowing any
		// host effect. The exact previous generation must have retired.
		if act.Spec.ConcurrentDirPools && in.Epoch > 1 {
			previous := DirLaneIdentity{Controller: in.Controller, GroupID: in.GroupID, Host: in.Host, Pool: in.Pool, Epoch: in.Epoch - 1}
			var released bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM guarded_dir_lane_reservations
				WHERE lane_id=? AND request_key=? AND state='released' AND epoch=? AND host=? AND pool=?)`,
				previous.Digest(), previous.AllocationID(), previous.Epoch, in.Host, in.Pool).Scan(&released); err != nil {
				return nil, err
			}
			if !released {
				return nil, ErrGuardedDirLifecycle
			}
		}
		var loanSeq int64
		if loan.loan != nil {
			loanSeq, err = nativeAuditSequence(tx, "share_loan", in.LaneID, s.now())
			if err != nil {
				return nil, err
			}
		}
		seq, err := nativeAuditSequence(tx, "guarded_dir_lane_reserved", in.LaneID, s.now())
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec("INSERT INTO guarded_dir_lane_reservations ("+dirLaneReservationCols+") VALUES(?,?,?,?,?,?,?,?,?,?,'reserved',?,?)",
			in.LaneID, in.Controller, in.GroupID, in.Host, in.Epoch, in.RepositoryNumericID,
			in.WorkflowDefinitionID, in.WorkflowJobID, in.Pool, in.RequestKey, auth.Generation, seq); err != nil {
			if strings.Contains(err.Error(), "UNIQUE constraint failed") {
				return nil, ErrDirLaneCapacityHeld
			}
			return nil, err
		}
		if _, err := tx.Exec("INSERT INTO guarded_dir_lane_resources VALUES(?,?,?,?,?)", in.LaneID, size.CPU, size.RAM, size.Disk, size.Runners); err != nil {
			return nil, err
		}
		if err := loan.loan.record(tx, in.LaneID, loanSeq); err != nil {
			return nil, err
		}
		in.State, in.Generation, in.Sequence = "reserved", auth.Generation, seq
		return json.Marshal(in)
	}, checkPlan)
	if err != nil {
		if errors.Is(err, errLaneDemandExcluded) {
			// Observation-only requests could never have committed an award.
			if plans[0].WaitOnly || s.fenceExcludedLanePlan(ctx, env, in, birthExpiry) {
				return DirLaneReservation{}, false, 0, ErrBrokerConflict
			}
			return DirLaneReservation{}, false, 0, ErrGuardedDirLifecycle
		}
		s.observeDirLaneWait(ctx, env, in, err)
		return DirLaneReservation{}, false, 0, err
	}
	if json.Unmarshal(raw, &out) != nil {
		return DirLaneReservation{}, false, 0, ErrUncertain
	}
	return out, replay, seq, nil
}

// ReleaseDirLane acknowledges the exact retirement for journal sealing. Only the
// physical release transaction can change a consumed lane to released.
func (s *SQLiteStore) ReleaseDirLane(ctx context.Context, env Tier1WriterEnvelope, laneID string) (bool, int64, error) {
	if (env.Role != Tier1RoleOwner && env.Role != Tier1RoleBirth) || !nonZeroDigest(laneID) {
		return false, 0, ErrGuardedDirLifecycle
	}
	env.OpKind = "release_guarded_dir_lane"
	_, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if err := initDirLaneReservations(tx, act.Spec.ConcurrentDirPools); err != nil {
			return nil, err
		}
		row, err := scanDirLaneReservation(tx.QueryRow("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE lane_id=?", laneID))
		if err != nil || row.State != "released" || !act.Spec.AuthorizesLanePeer(row.Host, row.Pool, env.CallerFingerprint) {
			return nil, ErrGuardedDirLifecycle
		}
		return json.Marshal(struct{}{})
	})
	return replay, seq, err
}

func (s *SQLiteStore) checkDirLaneCapacity(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState, peer string, r DirLaneReservation, now time.Time, size *Resources, requiredProfile string, loan *lendingCheck) error {
	if auth.GrantsPaused || auth.Status != "active" || r.Controller != act.Spec.ControllerID || !act.Spec.AuthorizesLanePeer(r.Host, r.Pool, peer) {
		return ErrGuardedDirLifecycle
	}
	var scope Tier1ScopePin
	for _, candidate := range act.Spec.Scopes {
		if candidate.Host == r.Host && candidate.GroupID == r.GroupID && candidate.PoolID == r.Pool && candidate.StorageBackend == nativeidentity.DirStorageBackend {
			scope = candidate
			break
		}
	}
	config, ready, _, _, err := sqliteMetadata(tx)
	birth, pending := act.Spec.PendingBirthScope(r.Pool)
	if (!pending && scope.Host == "") || err != nil || !ready || !sqliteObservationsFresh(config, now) {
		return ErrGuardedDirLifecycle
	}
	status := fairStatus(tx, config, r.Host, now)
	if policy := config.Hosts[r.Host].FairUse; policy != nil && policy.Mode == "enforce" && !status.Runtime.CoversDIR(r.Pool, "") {
		return laneWaitReason("dir_cpu_boundary_unverified")
	}
	if status.Held {
		return laneWaitReason("host_resource_policy")
	}
	reserved, err := sqliteReservations(tx)
	if err != nil {
		return err
	}
	inventory, err := sqliteInventory(tx)
	if err != nil {
		return err
	}
	released, err := sqliteReleasedKeys(tx)
	if err != nil {
		return err
	}
	allocated, err := sqliteAllocationsWithGrants(tx, config, reserved, inventory, released)
	if err != nil {
		return err
	}
	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return err
	}
	shared, err := s.readSharedAdmission(tx, policy, allocated)
	if err != nil || shared == nil {
		return ErrGuardedDirLifecycle
	}
	repo := shared.accounting(r.Pool).Repository
	if loan != nil && policy.Sharing != nil && policy.Sharing.Shares[repo].Normal > 0 && shared.runners[repo] >= policy.Sharing.Shares[repo].Normal {
		if err := validateSharing(tx, policy, &act.Spec); err != nil {
			return err
		}
		if err := policy.Sharing.selectLoan(tx, shared, policy, r, now, loan); err != nil {
			return err
		}
	}
	if pending {
		if birth.Scope.Host != r.Host || birth.Scope.GroupID != r.GroupID || shared.groups.byPool[r.Pool] != r.GroupID {
			return ErrGuardedDirLifecycle
		}
		if err := pendingBirthCapacity(r, birth.Resources, config, allocated, shared); err != nil {
			return err
		}
	} else {
		if !shared.matchesTier1Scope(scope) {
			return ErrGuardedDirLifecycle
		}
		bindings, err := sqliteHostBindings(tx, config)
		if err != nil {
			return err
		}
		bindings, err = poolNativeBindings(tx, r.Pool, bindings)
		if err != nil {
			return err
		}
		p := shared.profiles[r.Pool]
		g := BrokerGrantSpec{Authority: scope.Authority, Host: r.Host, HostBindingSequence: bindings[r.Host].Sequence, Resources: p.Resources, Execution: p.Execution, ExpiresAt: now.Add(time.Minute)}
		switch {
		case !shared.permitsHost(r.Pool, r.Host, g.HostBindingSequence, config):
			return laneWaitReason("host_eligibility")
		case !allocated.fitsHeavy(r.Host, config.Hosts[r.Host], p.Resources):
			return laneWaitReason("host_heavy_limit")
		case !brokerGrantPlacementFits(g, config, bindings, allocated, now):
			return explainLaneRefusal(r, p.Resources, config, allocated, shared, "placement_budget")
		case !shared.permitsGroup(r.Pool, r.Host, allocated, p.Resources):
			return explainLaneRefusal(r, p.Resources, config, allocated, shared, "group_budget")
		case !shared.permitsCharge(r.Pool, p.Resources, 1, allocated.Pools[r.Pool].Runners):
			return explainLaneRefusal(r, p.Resources, config, allocated, shared, "repository_or_pool_limit")
		}
	}
	var duplicate bool
	err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM guarded_dir_lane_reservations WHERE request_key=? OR (repository_numeric_id=? AND workflow_job_id=?))", r.RequestKey, r.RepositoryNumericID, r.WorkflowJobID).Scan(&duplicate)
	if err != nil {
		return err
	}
	if duplicate {
		return ErrDirLaneCapacityHeld
	}
	profile := shared.accounting(r.Pool)
	if requiredProfile != "" && profile.SizeProfile != requiredProfile {
		return ErrDenied
	}
	*size = profile.Resources
	return nil
}

// DirLaneWaitKey keeps refusal observations disjoint from allocation
// identities and bound to one exact job on the commissioned lane.
func DirLaneWaitKey(allocation string, repo, job int64) string {
	return evidenceDigest([]byte(fmt.Sprintf("tier1-op-id/v1\x00lane-capacity-observation\x00%s/%d/%d", allocation, repo, job)))
}

func pendingBirthEvidence(b Tier1BirthScope, r DirLaneReservation, proof DirLanePlanFence, now time.Time) bool {
	host, ownership := proof.PendingHost, proof.PendingOwnership
	sc := b.Scope
	key := sc.RequestKey
	if proof.WaitOnly {
		key = DirLaneWaitKey(sc.RequestKey, r.RepositoryNumericID, r.WorkflowJobID)
	}
	return r.Epoch == 1 && r.Controller == sc.Controller && r.Host == sc.Host && r.GroupID == sc.GroupID && r.Pool == sc.PoolID &&
		r.RequestKey == key && r.RepositoryNumericID == sc.RepositoryNumericID &&
		host.Valid() && host.Scope() == sc && host.ServerSPKI() == b.CommissionerSPKI && host.BootID() == b.BootID &&
		freshBirth(now, host.ObservedAt()) && freshBirth(now, ownership.ObservedAt()) && b.matchesStock(ownership)
}

func pendingBirthCapacity(r DirLaneReservation, size Resources, cfg Config, a Allocations, shared *sharedAdmission) error {
	h, hostExists := cfg.Hosts[r.Host]
	p, poolExists := cfg.Pools[r.Pool]
	switch {
	case !hostExists || !poolExists || !contains(p.Hosts, r.Host) || h.Mode != "enabled" || !h.Healthy:
		return laneWaitReason("host_eligibility")
	case !a.fitsHeavy(r.Host, h, size):
		return laneWaitReason("host_heavy_limit")
	case cfg.Global.Disk <= 0 || h.Budget.Disk <= 0 || p.Budget.Disk <= 0 || !fits(a.Global, size, cfg.Global) || !fits(a.Hosts[r.Host], size, h.Budget) || !fits(a.Pools[r.Pool], size, p.Budget):
		return explainLaneRefusal(r, size, cfg, a, shared, "placement_budget")
	case !shared.permitsGroup(r.Pool, r.Host, a, size):
		return explainLaneRefusal(r, size, cfg, a, shared, "group_budget")
	case !shared.permitsCharge(r.Pool, size, 1, a.Pools[r.Pool].Runners):
		return explainLaneRefusal(r, size, cfg, a, shared, "repository_or_pool_limit")
	}
	return nil
}

func dirLaneTableExists(tx *sql.Tx) (bool, error) {
	var exists bool
	err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='guarded_dir_lane_reservations' AND type='table')").Scan(&exists)
	return exists, err
}

func consumeDirLaneReservation(tx *sql.Tx, a nativeidentity.DirAllocation, grantSize Resources, requiredGeneration uint64) error {
	exists, err := dirLaneTableExists(tx)
	if err != nil {
		return err
	}
	if !exists {
		if requiredGeneration != 0 {
			return ErrGuardedDirLifecycle
		}
		return nil
	}
	row, err := scanDirLaneReservation(tx.QueryRow("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE request_key=?", a.RequestKey))
	if errors.Is(err, sql.ErrNoRows) {
		if requiredGeneration != 0 {
			return ErrGuardedDirLifecycle
		}
		return nil
	}
	if err != nil {
		return err
	}
	if requiredGeneration != 0 && (!row.Valid() || !row.matchesConcurrentIdentity(false) || row.Generation != requiredGeneration) {
		return ErrGuardedDirLifecycle
	}
	if row.State != "reserved" || row.GroupID != a.GroupID || row.Host != a.Host || row.Controller != a.Controller || row.Pool != a.GARMPoolID || row.RequestKey != a.RequestKey {
		return ErrDirLaneCapacityHeld
	}
	var reservedSize Resources
	if err := tx.QueryRow("SELECT cpu,ram,disk,runners FROM guarded_dir_lane_resources WHERE lane_id=?", row.LaneID).Scan(&reservedSize.CPU, &reservedSize.RAM, &reservedSize.Disk, &reservedSize.Runners); err != nil {
		return err
	}
	if reservedSize != grantSize {
		return ErrGuardedDirLifecycle
	}
	result, err := tx.Exec(`UPDATE guarded_dir_lane_reservations SET state='consumed'
		WHERE lane_id=? AND state='reserved' AND (SELECT count(*) FROM guarded_dir_lane_reservations WHERE request_key=?)=1`,
		row.LaneID, row.RequestKey)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrGuardedDirLifecycle
	}
	return nil
}

// LookupDirLaneReservation reads the writer-owned status of one exact staged allocation.
// Only ActiveReleaseGuardedDir transitions consumed work to released.
func (s *SQLiteStore) LookupDirLaneReservation(ctx context.Context, requestKey string) (DirLaneReservation, error) {
	var row DirLaneReservation
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		exists, err := dirLaneTableExists(tx)
		if err != nil {
			return err
		}
		if !exists {
			return sql.ErrNoRows
		}
		row, err = scanDirLaneReservation(tx.QueryRow("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE request_key=?", requestKey))
		if err == nil && row.State == "reserved" {
			if err := verifyDirLaneUpgrade(tx); err != nil {
				return err
			}
			if err := lookupTransferredPreparation(tx, &row); err != nil {
				return err
			}
			return tx.QueryRow("SELECT disk FROM guarded_dir_lane_resources WHERE lane_id=?", row.LaneID).Scan(&row.FrozenDiskMiB)
		}
		return err
	})
	return row, err
}

// ReadDirLaneReservations reads the complete ordered history for a group.
func (s *SQLiteStore) ReadDirLaneReservations(ctx context.Context, groupID string) ([]DirLaneReservation, error) {
	var out []DirLaneReservation
	if s == nil || ctx == nil || !routeUUID(groupID) {
		return nil, ErrGuardedDirLifecycle
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		exists, err := dirLaneTableExists(tx)
		if err != nil || !exists {
			return err
		}
		rows, err := tx.Query("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE group_id=? ORDER BY rowid", groupID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanDirLaneReservation(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// DirLaneForGrant resolves the exact committed batch on retry. A fresh proposal
// may only select the matching live reservation on the allocator-selected host.
func (s *SQLiteStore) DirLaneForGrant(ctx context.Context, batchID, host, pool string) (string, error) {
	var key string
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		exists, err := dirLaneTableExists(tx)
		if err != nil {
			return err
		}
		if !exists {
			return ErrGuardedDirLifecycle
		}
		var links bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='guarded_dir_grant_links' AND type='table')").Scan(&links); err != nil {
			return err
		}
		if links {
			err = tx.QueryRow(`SELECT r.request_key FROM guarded_dir_lane_reservations r JOIN guarded_dir_grant_links l ON l.request_key=r.request_key
 JOIN broker_grants g ON g.grant_id=l.grant_id WHERE g.batch_id=? AND r.host=? AND r.pool=?`, batchID, host, pool).Scan(&key)
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		return tx.QueryRow("SELECT request_key FROM guarded_dir_lane_reservations WHERE state='reserved' AND host=? AND pool=?", host, pool).Scan(&key)
	})
	return key, err
}

// Reserved storage consumes its full immutable runner profile before any host effect.
// Grant redemption changes the lane to consumed before accounting the grant in
// the same transaction. A predecessor missing its charge data fails closed.
func addReservedDirLaneCharges(tx *sql.Tx, c Config, a *Allocations) error {
	preps, err := readDirPreparations(tx)
	if err != nil {
		return err
	}
	for _, p := range preps {
		if !a.addPoolCharge(c, p.Host, p.Pool, p.Size) {
			return ErrDenied
		}
	}
	exists, err := dirLaneTableExists(tx)
	if err != nil || !exists {
		return err
	}
	if err := verifyDirLaneUpgrade(tx); err != nil {
		return err
	}
	var pending bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM guarded_dir_lane_reservations WHERE state='reserved')").Scan(&pending); err != nil || !pending {
		return err
	}
	rows, err := tx.Query("SELECT r.host,r.pool,s.cpu,s.ram,s.disk,s.runners FROM guarded_dir_lane_reservations r LEFT JOIN guarded_dir_lane_resources s ON s.lane_id=r.lane_id WHERE r.state='reserved'")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var host, pool string
		var size Resources
		if err := rows.Scan(&host, &pool, &size.CPU, &size.RAM, &size.Disk, &size.Runners); err != nil {
			return err
		}
		if size.CPU <= 0 || size.RAM <= 0 || size.Disk <= 0 || size.Runners != 1 || !a.addPoolCharge(c, host, pool, size) {
			return ErrGuardedDirLifecycle
		}
	}
	return rows.Err()
}

func stagedDirGrants(tx *sql.Tx) (map[string]bool, error) {
	exists, err := dirLaneTableExists(tx)
	if err != nil || !exists {
		return nil, err
	}
	var links bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='guarded_dir_grant_links' AND type='table')").Scan(&links); err != nil || !links {
		return nil, err
	}
	rows, err := tx.Query(`SELECT g.grant_id FROM guarded_dir_lane_reservations r JOIN guarded_dir_grant_links l ON l.request_key=r.request_key
 JOIN broker_grants g ON g.grant_id=l.grant_id WHERE r.state='consumed' AND g.state='unused'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	staged := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		staged[id] = true
	}
	return staged, rows.Err()
}
