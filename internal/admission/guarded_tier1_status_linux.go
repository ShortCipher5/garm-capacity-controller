//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

type GuardedTier1AllocationState string

const (
	Tier1StateActiveCharged             GuardedTier1AllocationState = "active_charged"
	Tier1StateBlockedCreateUnresolved   GuardedTier1AllocationState = "blocked_create_unresolved_retain_charge"
	Tier1StateBlockedBusyJob            GuardedTier1AllocationState = "blocked_runner_job_in_progress"
	Tier1StateBlockedUndrainedRunner    GuardedTier1AllocationState = "blocked_runner_not_drained"
	Tier1StateBlockedRetirementOutcome  GuardedTier1AllocationState = "blocked_retirement_outcome_unknown"
	Tier1StateBlockedAwaitingPhysProof  GuardedTier1AllocationState = "blocked_awaiting_zfs_physical_retirement_proof"
	Tier1StateBlockedOwnerFence         GuardedTier1AllocationState = "blocked_owner_epoch_unavailable_or_replaced"
	Tier1StateBlockedSameNameTurnover   GuardedTier1AllocationState = "blocked_same_name_replacement_detected"
	Tier1StateBlockedUnqualifiedBackend GuardedTier1AllocationState = "blocked_unqualified_storage_backend"
	Tier1StateReleasedOnce              GuardedTier1AllocationState = "released_once"
)

type GuardedTier1RunnerReport struct {
	RequestKey        string                      `json:"request_key"`
	PermitID          string                      `json:"permit_id"`
	Handle            string                      `json:"handle,omitempty"`
	Pool              string                      `json:"pool"`
	Host              string                      `json:"host"`
	GroupID           string                      `json:"group_id,omitempty"`
	NativeName        string                      `json:"native_name"`
	StockInstanceID   string                      `json:"stock_instance_id"`
	RunnerID          int64                       `json:"runner_id"`
	OwnerIncarnation  string                      `json:"owner_incarnation"`
	ResourceID        string                      `json:"resource_id,omitempty"`
	Generation        string                      `json:"generation,omitempty"`
	StorageBackend    string                      `json:"storage_backend,omitempty"`
	Dataset           string                      `json:"dataset,omitempty"`
	DatasetGUID       string                      `json:"dataset_guid,omitempty"`
	PIDNamespaceInode uint64                      `json:"pid_namespace_inode,omitempty"`
	CgroupInode       uint64                      `json:"cgroup_inode,omitempty"`
	ChargedRunners    int64                       `json:"charged_runners"`
	State             GuardedTier1AllocationState `json:"state"`
}

type GuardedTier1StatusReport struct {
	ObservedAt        time.Time                  `json:"observed_at"`
	Ready             bool                       `json:"ready"`
	Epoch             int64                      `json:"epoch"`
	PolicyRevision    int64                      `json:"policy_revision"`
	GlobalRunners     int64                      `json:"global_runners"`
	GroupCharged      map[string]int64           `json:"group_charged"`
	GroupLimits       map[string]int64           `json:"group_limits"`
	BoundOwnerEpochs  []NativeOwnerEpochBinding  `json:"bound_owner_epochs"`
	RunnerAllocations []GuardedTier1RunnerReport `json:"runner_allocations"`
}

// ListActiveGuardedStockBindings returns all non-released, non-cancelled
// GuardedStockPhysicalBinding records for authority in deterministic order.
func (s *SQLiteStore) ListActiveGuardedStockBindings(ctx context.Context, authority StockProviderAuthority) ([]GuardedStockPhysicalBinding, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() {
		return nil, ErrGuardedStockCreate
	}
	var out []GuardedStockPhysicalBinding
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrGuardedStockCreate
		}
		rows, err := tx.Query("SELECT handle FROM guarded_stock_physical_bindings ORDER BY record_sequence ASC")
		if err != nil {
			return err
		}
		var handles []string
		for rows.Next() {
			var h string
			if err := rows.Scan(&h); err != nil {
				rows.Close()
				return err
			}
			handles = append(handles, h)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		for _, raw := range handles {
			h, err := stockhandle.Parse(raw)
			if err != nil {
				return ErrGuardedStockCreate
			}
			// Skip bindings belonging to other pool authorities.
			var storedAuth StockProviderAuthority
			var payloadRaw string
			if err := tx.QueryRow("SELECT payload FROM offline_stock_create_handles WHERE handle=?", h.String()).Scan(&payloadRaw); err != nil {
				return ErrGuardedStockCreate
			}
			var handleRec StockCreateHandleRecord
			if err := nativeUnmarshalHandle(payloadRaw, &handleRec); err != nil {
				return ErrGuardedStockCreate
			}
			storedAuth = handleRec.Authority
			if storedAuth != authority {
				continue
			}
			binding, err := guardedStockPhysicalBindingTx(tx, authority, h)
			if err != nil {
				return err
			}
			var inactive bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM releases WHERE request_key=?)
OR EXISTS(SELECT 1 FROM cancellations WHERE request_key=?)`, binding.RequestKey, binding.RequestKey).Scan(&inactive); err != nil {
				return err
			}
			if inactive {
				continue
			}
			out = append(out, binding)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func nativeUnmarshalHandle(raw string, out *StockCreateHandleRecord) error {
	if len(raw) == 0 || len(raw) > 4096 {
		return ErrGuardedStockCreate
	}
	return json.Unmarshal([]byte(raw), out)
}

// InspectGuardedTier1Status produces an operator-facing read-only diagnostic of
// all Tier 1 owner epochs, shared-group runner charges, and explicit per-runner
// blocked or released states without mutating the ledger or contacting hosts.
func (s *SQLiteStore) InspectGuardedTier1Status(ctx context.Context) (GuardedTier1StatusReport, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() {
		return GuardedTier1StatusReport{}, ErrNativeOwnerFence
	}
	report := GuardedTier1StatusReport{
		GroupCharged: map[string]int64{},
		GroupLimits:  map[string]int64{},
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrNativeOwnerFence
		}
		cfg, ready, epoch, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		report.ObservedAt = s.now().UTC()
		report.Ready = ready && sqliteObservationsFresh(cfg, s.now())
		report.Epoch = epoch

		policy, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		report.PolicyRevision = policy.Revision
		groups, err := indexGroups(policy)
		if err != nil {
			return err
		}
		reservations, err := sqliteReservations(tx)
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
		allocated, err := sqliteAllocationsWithGrants(tx, cfg, reservations, inventory, released)
		if err != nil {
			return err
		}
		report.GlobalRunners = allocated.Global.Runners
		for _, g := range policy.Groups {
			used, ok := groups.charged(g.ID, allocated)
			if !ok {
				return ErrDenied
			}
			report.GroupCharged[g.ID] = used.Runners
			report.GroupLimits[g.ID] = g.Limit.Runners
		}

		epochRows, err := tx.Query("SELECT domain_binding_sequence FROM guarded_native_owner_epochs ORDER BY domain_binding_sequence ASC")
		if err != nil {
			return err
		}
		var seqs []int64
		for epochRows.Next() {
			var seq int64
			if err := epochRows.Scan(&seq); err != nil {
				epochRows.Close()
				return err
			}
			seqs = append(seqs, seq)
		}
		if err := epochRows.Err(); err != nil {
			epochRows.Close()
			return err
		}
		epochRows.Close()
		for _, seq := range seqs {
			bound, err := nativeOwnerEpochRecordTx(tx, seq)
			if err != nil {
				return err
			}
			report.BoundOwnerEpochs = append(report.BoundOwnerEpochs, bound)
		}

		intentRows, err := tx.Query("SELECT request_key FROM guarded_stock_create_intents ORDER BY record_sequence ASC")
		if err != nil {
			return err
		}
		var reqKeys []string
		for intentRows.Next() {
			var k string
			if err := intentRows.Scan(&k); err != nil {
				intentRows.Close()
				return err
			}
			reqKeys = append(reqKeys, k)
		}
		if err := intentRows.Err(); err != nil {
			intentRows.Close()
			return err
		}
		intentRows.Close()

		for _, reqKey := range reqKeys {
			intent, err := guardedStockCreateIntentTx(tx, reqKey)
			if err != nil {
				return err
			}
			dispatch, _, err := dispatchRecord(tx, reqKey)
			if err != nil {
				return err
			}
			groupID := groups.byPool[intent.Authority.PoolID]
			entry := GuardedTier1RunnerReport{
				RequestKey:       intent.RequestKey,
				PermitID:         intent.PermitID,
				Pool:             intent.Authority.PoolID,
				Host:             intent.Host,
				GroupID:          groupID,
				NativeName:       intent.NativeName,
				StockInstanceID:  intent.StockInstanceID,
				RunnerID:         intent.RunnerID,
				OwnerIncarnation: intent.OwnerIncarnation,
				ChargedRunners:   1,
			}
			if _, relErr := releaseRecord(tx, reqKey); relErr == nil {
				entry.ChargedRunners = 0
				entry.State = Tier1StateReleasedOnce
			} else if dispatch.State != "confirmed" {
				entry.State = Tier1StateBlockedCreateUnresolved
			} else {
				var rawHandle string
				if err := tx.QueryRow("SELECT handle FROM offline_stock_create_handles WHERE permit_id=?", intent.PermitID).Scan(&rawHandle); err != nil {
					entry.State = Tier1StateBlockedCreateUnresolved
				} else if h, err := stockhandle.Parse(rawHandle); err == nil {
					if phys, pErr := guardedStockPhysicalBindingTx(tx, intent.Authority, h); pErr == nil {
						entry.Handle = h.String()
						entry.ResourceID = phys.ResourceID
						entry.Generation = phys.Generation
						entry.StorageBackend = phys.StorageBackend
						entry.Dataset = phys.Dataset
						entry.DatasetGUID = phys.DatasetGUID
						entry.PIDNamespaceInode = phys.PIDNamespaceInode
						entry.CgroupInode = phys.CgroupInode
						entry.State = classifyDurableRunnerStateTx(tx, phys)
					} else {
						entry.State = Tier1StateBlockedCreateUnresolved
					}
				}
			}
			report.RunnerAllocations = append(report.RunnerAllocations, entry)
		}
		sort.Slice(report.RunnerAllocations, func(i, j int) bool {
			return report.RunnerAllocations[i].RequestKey < report.RunnerAllocations[j].RequestKey
		})
		return nil
	})
	if err != nil {
		return GuardedTier1StatusReport{}, err
	}
	return report, nil
}

func classifyDurableRunnerStateTx(tx *sql.Tx, phys GuardedStockPhysicalBinding) GuardedTier1AllocationState {
	if phys.StorageBackend != "zfs" {
		return Tier1StateBlockedUnqualifiedBackend
	}
	if _, _, err := nativeRetirementIntent(tx, phys.PermitID); !errors.Is(err, sql.ErrNoRows) {
		if err == nil {
			deleted, err := nativeRetirementClaimByStep(tx, phys.PermitID, NativeRetireDelete)
			if err == nil {
				if _, err := nativeRetirementReceipt(tx, deleted.ID, "succeeded"); err == nil {
					return Tier1StateBlockedAwaitingPhysProof
				}
			}
		}
		return Tier1StateBlockedRetirementOutcome
	}
	_, inProgErr := nativeJobRecord(tx, phys.PermitID, "in_progress")
	_, compErr := nativeJobRecord(tx, phys.PermitID, "completed")
	if inProgErr == nil && errors.Is(compErr, sql.ErrNoRows) {
		return Tier1StateBlockedBusyJob
	}
	if _, fenceErr := nativeRootFence(tx, phys.PermitID); errors.Is(fenceErr, sql.ErrNoRows) {
		return Tier1StateBlockedUndrainedRunner
	}
	return Tier1StateActiveCharged
}

// InspectGuardedTier1SQLiteFile opens an existing private offline SQLite ledger
// strictly read-only (never creating or migrating files) and returns the
// operator-facing Tier 1 status and blocked-state report.
func InspectGuardedTier1SQLiteFile(ctx context.Context, source string) (GuardedTier1StatusReport, error) {
	path, err := sqliteRuntimePrivatePath(source, true)
	if err != nil {
		return GuardedTier1StatusReport{}, err
	}
	store := &SQLiteStore{path: path, now: time.Now}
	return store.InspectGuardedTier1Status(ctx)
}

// PrepareGuardedTier1SQLiteFile explicitly installs the v2 stock handle journal
// and additive Tier 1 owner-epoch and physical-binding tables on an existing
// private offline qualification ledger without altering PRAGMA user_version or
// enabling live runtime writes.
func PrepareGuardedTier1SQLiteFile(ctx context.Context, source string) error {
	path, err := sqliteRuntimePrivatePath(source, true)
	if err != nil {
		return err
	}
	store, err := OpenSQLite(path, Config{})
	if err != nil {
		return err
	}
	defer store.Close()
	return store.PrepareGuardedStockTier1Journal(ctx)
}
