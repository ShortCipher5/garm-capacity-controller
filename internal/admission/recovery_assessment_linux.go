package admission

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"os"
)

// RecoveryAssessment is advisory evidence from one read-only ledger snapshot.
// It never establishes physical absence, exclusive writer control or permission
// to resume. Entries include all reservations (not only visibly failed ones):
// a confirmed create is not proof that the resource is still present or idle.
type RecoveryAssessment struct {
	// For disabled v33 artifacts, include the entire ledger charge even
	// when a page contains no reservations (e.g. a reserved DIR lane).
	ArtifactKind     string          `json:"artifact_kind,omitempty"`
	GlobalAllocated  *Resources      `json:"global_allocated,omitempty"`
	Entries          []RecoveryEntry `json:"entries"`
	NextAfter        string          `json:"next_after,omitempty"`
	ResumeAuthorized bool            `json:"resume_authorized"`
	Blockers         []string        `json:"blockers"`
}

type RecoveryEntry struct {
	RequestKey           string `json:"request_key"`
	Pool                 string `json:"pool"`
	Host                 string `json:"host"`
	State                string `json:"reservation_state"`
	DispatchState        string `json:"dispatch_state"`
	LinkedInventoryCount int    `json:"linked_inventory_count"`
	HistoricalRelease    bool   `json:"historical_release"`
	// LedgerCharged describes the reservation alone; a historical release
	// can coexist with inventory that still consumes capacity.
	LedgerCharged bool `json:"ledger_charged"`
	// HistoricalReleaseWithChargedInventory reports only rows still linked
	// to this reservation. False does not rule out unlinked inventory or
	// establish physical absence.
	HistoricalReleaseWithChargedInventory bool   `json:"historical_release_with_charged_inventory"`
	RequiredAction                        string `json:"required_action"`
}

// AssessRecoverySQLiteFile never opens a writer, migrates a ledger or creates a
// missing source. Pagination bounds response size; pages are separate snapshots
// and are NOT a consistent inventory across concurrent writes. This is local
// diagnostic data only, never authority to replay work, release or resume.
func AssessRecoverySQLiteFile(ctx context.Context, source, after string, limit int) (RecoveryAssessment, error) {
	if limit < 1 || limit > 100 || (after != "" && !bindingName(after)) {
		return RecoveryAssessment{}, ErrDenied
	}
	store, err := recoveryReader(source, false)
	if err != nil {
		return RecoveryAssessment{}, err
	}
	result := RecoveryAssessment{Entries: []RecoveryEntry{}, Blockers: []string{
		"external_writer_fence_unverified", "fresh_complete_physical_inventory_required",
		"job_assignment_and_completion_authority_unqualified", "retirement_finalizer_unimplemented",
		"backup_or_restore_artifacts_cannot_be_activated",
	}}
	err = store.readTransaction(ctx, func(tx *sql.Tx) error {
		if store.expectedSchemaVersion() == sqliteTier1ActiveVersion {
			kind, allocated, err := assessDisabledArtifact(ctx, tx, sqliteTier1ActiveVersion)
			if err != nil {
				return err
			}
			result.ArtifactKind, result.GlobalAllocated = kind, &allocated
			result.Blockers = []string{
				"external_writer_fence_unverified", "fresh_complete_physical_inventory_required",
				"post_backup_execution_history_unverified", "backup_or_restore_artifacts_cannot_be_activated",
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT r.request_key,r.pool,r.host,r.state,
   COALESCE(d.state,'not_dispatched'),
   (SELECT COUNT(*) FROM inventory i WHERE i.reservation_key=r.request_key),
   EXISTS(SELECT 1 FROM releases x WHERE x.request_key=r.request_key)
   FROM reservations r LEFT JOIN dispatches d ON d.reservation_key=r.request_key
   WHERE r.request_key>? ORDER BY r.request_key LIMIT ?`, after, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var entry RecoveryEntry
			if err := rows.Scan(&entry.RequestKey, &entry.Pool, &entry.Host, &entry.State, &entry.DispatchState, &entry.LinkedInventoryCount, &entry.HistoricalRelease); err != nil {
				return err
			}
			if len(result.Entries) == limit {
				result.NextAfter = result.Entries[limit-1].RequestKey
				break
			}
			entry.LedgerCharged = !entry.HistoricalRelease
			entry.HistoricalReleaseWithChargedInventory = entry.HistoricalRelease && entry.LinkedInventoryCount > 0
			switch {
			case entry.HistoricalRelease:
				entry.RequiredAction = "review_historical_release_against_authoritative_inventory"
			case entry.State == "deleting":
				entry.RequiredAction = "retain_charge_do_not_repeat_delete"
			case entry.DispatchState == "intent" || entry.DispatchState == "submitted" || entry.DispatchState == "unknown":
				entry.RequiredAction = "retain_charge_resolve_original_dispatch_without_redispatch"
			default:
				entry.RequiredAction = "retain_charge_reconcile_exact_resource_identity"
			}
			result.Entries = append(result.Entries, entry)
		}
		return rows.Err()
	})
	if err != nil {
		return RecoveryAssessment{}, err
	}
	return result, nil
}

// assessDisabledArtifact verifies historical evidence only. Neither a writer
// identity nor a runtime-bound store is required or constructed.
func assessDisabledArtifact(ctx context.Context, tx *sql.Tx, version int) (string, Resources, error) {
	var kind, lineage string
	if err := tx.QueryRowContext(ctx, `SELECT runtime_kind,lineage_id FROM ledger_lineage JOIN metadata USING(id)
		WHERE id=1 AND ready=0 AND nonce='' AND began_at=''`).Scan(&kind, &lineage); err != nil || !nonZeroDigest(lineage) {
		return "", Resources{}, ErrRuntimeLineage
	}
	var offset int
	switch kind {
	case "archive":
	case "restored":
		offset = 1
	default:
		return "", Resources{}, ErrRuntimeLineage
	}
	if err := checkRecoveryAuditRange(tx); err != nil {
		return "", Resources{}, err
	}
	// Restore appends exactly one event to the original archive.
	var valid bool
	if tx.QueryRowContext(ctx, `SELECT
		(SELECT kind='backup_created' AND request_key='' FROM audit ORDER BY sequence DESC LIMIT 1 OFFSET ?) AND
		(?=0 OR (SELECT kind='backup_restored' AND request_key='' FROM audit ORDER BY sequence DESC LIMIT 1))`, offset, offset).Scan(&valid) != nil || !valid {
		return "", Resources{}, ErrRuntimeLineage
	}
	if version == sqliteTier1ActiveVersion {
		if err := sqliteCheckTier1Contents(tx, lineage); err != nil {
			return "", Resources{}, err
		}
	}
	if err := sqliteReleaseCheck(ctx, version)(tx); err != nil {
		return "", Resources{}, err
	}
	config, _, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return "", Resources{}, err
	}
	reservations, err := sqliteReservations(tx)
	if err != nil {
		return "", Resources{}, err
	}
	inventory, err := sqliteInventory(tx)
	if err != nil {
		return "", Resources{}, err
	}
	released, err := sqliteReleasedKeys(tx)
	if err != nil {
		return "", Resources{}, err
	}
	allocated, err := sqliteAllocationsWithGrants(tx, config, reservations, inventory, released)
	if err != nil {
		return "", Resources{}, err
	}
	return kind, allocated.Global, nil
}

func recoveryReader(source string, standalone bool) (*SQLiteStore, error) {
	path, err := sqliteRuntimePrivatePath(source, true)
	if err != nil {
		return nil, err
	}
	store := &SQLiteStore{path: path}
	// Only a finalized standalone v33 export is eligible. Route by the
	// header without opening an active WAL ledger or creating sidecars.
	// readTransaction independently checks the actual SQLite snapshot's
	// application ID and version, including committed WAL for ordinary v32.
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var header [64]byte
	_, err = file.ReadAt(header[:], 0)
	file.Close()
	if err != nil {
		return nil, err
	}
	version := binary.BigEndian.Uint32(header[60:])
	if version == sqliteTier1ActiveVersion || standalone {
		if header[18] != 1 || header[19] != 1 {
			return nil, ErrRuntimeLineage
		}
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
				return nil, ErrRuntimeLineage
			}
		}
		if version == sqliteTier1ActiveVersion {
			store.expectedVersion = sqliteTier1ActiveVersion
		}
	}
	return store, nil
}
