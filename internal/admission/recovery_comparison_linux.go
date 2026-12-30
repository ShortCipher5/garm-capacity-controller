package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"sort"
	"time"
)

// RecoveryComparison describes historical agreement only. No result is
// sufficient to infer current writer ownership or physical absence.
type RecoveryComparison struct {
	RestoredGeneration uint64               `json:"restored_writer_generation,omitempty"`
	LaterGeneration    uint64               `json:"later_writer_generation,omitempty"`
	Snapshot           RecoveryPoint        `json:"restored_snapshot"`
	Later              *RecoveryPoint       `json:"later_observation,omitempty"`
	Writer             string               `json:"writer_status"`
	ResumeAuthorized   bool                 `json:"resume_authorized"`
	Decision           string               `json:"decision"`
	Counts             map[string]int       `json:"counts"`
	Oldest             *time.Time           `json:"oldest_unresolved_event,omitempty"`
	Entries            []RecoveryDifference `json:"records"`
}

type RecoveryPoint struct {
	At            time.Time `json:"archive_created_at"`
	SourceThrough time.Time `json:"last_source_audit_at"`
	Sequence      int64     `json:"last_source_sequence"`
	Allocated     Resources `json:"global_charged"`
	Unlinked      int       `json:"unlinked_inventory"`
}

type RecoveryDifference struct {
	Reference      string    `json:"fingerprint"`
	Category       string    `json:"category"`
	Before         string    `json:"restored_state"`
	After          string    `json:"later_state"`
	At             time.Time `json:"first_recorded_at"`
	Classification string    `json:"classification"`
	Reviewer       string    `json:"reviewer"`
}

type historicalOperation struct {
	category, state, digest string
	at                      time.Time
	terminal                bool
}
type recoveryHistory struct {
	RecoveryPoint
	lineage         string
	generation      uint64
	orphans         map[[2]string]InventoryResource
	prefix, history [32]byte
	items           map[string]historicalOperation
}

func (h *recoveryHistory) add(category, key, state string, at time.Time, terminal bool, values ...any) error {
	encoded, err := json.Marshal(values)
	if err != nil || at.IsZero() || key == "" {
		return ErrConflict
	}
	id := evidenceDigest([]byte(h.lineage + "\x00" + category + "\x00" + key))
	if _, duplicate := h.items[id]; duplicate {
		return ErrConflict
	}
	h.items[id] = historicalOperation{category, state, evidenceDigest(encoded), at, terminal}
	return nil
}

// The immutable, AUTOINCREMENT audit journal has no pruning or ignored
// inserts. Require a dense range through SQLite's allocation high water mark.
// Counting obligations cannot reveal a missing historical event.
func checkRecoveryAuditRange(tx *sql.Tx) error {
	var complete bool
	if err := tx.QueryRow(`SELECT min(sequence)=1 AND count(*)=max(sequence)
		AND max(sequence)=(SELECT seq FROM sqlite_sequence WHERE name='audit')
		FROM audit`).Scan(&complete); err != nil || !complete {
		return ErrConflict
	}
	return nil
}

// Compare the actual source prefix, excluding the artifact-only audit
// suffix. A later wall clock or the same lineage alone cannot order copies.
func (h *recoveryHistory) readAudit(tx *sql.Tx, prefix int64) error {
	var archiveSeq int64
	var recorded string
	if err := tx.QueryRow("SELECT sequence,recorded_at FROM audit WHERE kind='backup_created' ORDER BY sequence DESC LIMIT 1").Scan(&archiveSeq, &recorded); err != nil {
		return err
	}
	at, err := time.Parse(time.RFC3339Nano, recorded)
	if err != nil || at.IsZero() {
		return ErrConflict
	}
	h.At = at
	rows, err := tx.Query("SELECT sequence,kind,request_key,recorded_at FROM audit WHERE sequence<? ORDER BY sequence", archiveSeq)
	if err != nil {
		return err
	}
	defer rows.Close()
	hash := sha256.New()
	enc := json.NewEncoder(hash)
	for rows.Next() {
		var kind, key string
		if err := rows.Scan(&h.Sequence, &kind, &key, &recorded); err != nil {
			return err
		}
		if kind == "backup_created" || kind == "backup_restored" {
			return ErrRuntimeLineage
		}
		h.SourceThrough, err = time.Parse(time.RFC3339Nano, recorded)
		if err != nil || h.SourceThrough.IsZero() {
			return ErrConflict
		}
		if err := enc.Encode([]any{h.Sequence, kind, key, recorded}); err != nil {
			return err
		}
		if h.Sequence == prefix {
			copy(h.prefix[:], hash.Sum(nil))
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if h.Sequence < 1 || h.SourceThrough.After(at) {
		return ErrConflict
	}
	copy(h.history[:], hash.Sum(nil))
	return nil
}

func (h *recoveryHistory) readOperations(tx *sql.Tx) error {
	reservations, err := sqliteReservations(tx)
	if err != nil {
		return err
	}
	inv, err := sqliteInventory(tx)
	if err != nil {
		return err
	}
	links := map[string]InventoryResource{}
	h.orphans = make(map[[2]string]InventoryResource)
	for _, resource := range inv {
		if resource.ReservationKey == "" {
			h.Unlinked++
			h.orphans[[2]string{resource.Host, resource.ID}] = resource
			continue
		}
		links[resource.ReservationKey] = resource
	}
	for key, r := range reservations {
		d, permit, err := dispatchRecord(tx, key)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		state := r.State
		if d.State != "" {
			state += "/" + d.State
		}
		release, err := releaseRecord(tx, key)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		terminal := err == nil
		if terminal {
			if release.Request != r.Request {
				return ErrConflict
			}
			state = "released"
		}
		if _, linked := links[key]; linked {
			state += "/linked"
			terminal = false
		}
		if err := h.add("reservation", key, state, r.CreatedAt, terminal, r, d, permit, release, links[key]); err != nil {
			return err
		}
	}
	rows, err := tx.Query("SELECT request_key,pool,host,cpu,ram,disk,runners,cancelled_at FROM cancellations")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		c, err := scanCancellation(rows.Scan)
		if err != nil {
			return err
		}
		if err := h.add("reservation", c.Request.Key, "cancelled_undispatched", c.CancelledAt, true, c); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	exists, err := dirLaneTableExists(tx)
	if err != nil || !exists {
		return err
	}
	lanes, err := tx.Query("SELECT " + dirLaneReservationCols + " FROM guarded_dir_lane_reservations")
	if err != nil {
		return err
	}
	defer lanes.Close()
	for lanes.Next() {
		r, err := scanDirLaneReservation(lanes)
		if err != nil || !r.Valid() {
			return ErrConflict
		}
		var recorded string
		if err := tx.QueryRow("SELECT recorded_at FROM audit WHERE sequence=? AND kind='guarded_dir_lane_reserved' AND request_key=?", r.Sequence, r.LaneID).Scan(&recorded); err != nil {
			return err
		}
		at, err := time.Parse(time.RFC3339Nano, recorded)
		if err != nil {
			return err
		}
		var size Resources
		if err := tx.QueryRow("SELECT cpu,ram,disk,runners FROM guarded_dir_lane_resources WHERE lane_id=?", r.LaneID).Scan(&size.CPU, &size.RAM, &size.Disk, &size.Runners); err != nil {
			return err
		}
		var release *FleetLaneRelease
		if r.State == "released" {
			release = fleetLaneRelease(tx, FleetLaneObservation{Host: r.Host, Pool: r.Pool, RequestKey: r.RequestKey})
		}
		if err := h.add("lane", r.LaneID, r.State, at, release != nil, r, size, release); err != nil {
			return err
		}
	}
	return lanes.Err()
}

func readRecoveryHistory(ctx context.Context, path, expected string, prefix int64) (recoveryHistory, error) {
	h := recoveryHistory{items: map[string]historicalOperation{}}
	reader, err := recoveryReader(path, true)
	if err != nil {
		return h, err
	}
	err = reader.readTransaction(ctx, func(tx *sql.Tx) error {
		var integrity string
		if tx.QueryRow("PRAGMA integrity_check").Scan(&integrity) != nil || integrity != "ok" {
			return ErrConflict
		}
		var invalid int
		if tx.QueryRow("SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&invalid) != nil || invalid != 0 {
			return ErrConflict
		}
		kind, allocated, err := assessDisabledArtifact(ctx, tx, reader.expectedSchemaVersion())
		if err != nil {
			return err
		}
		if kind != expected {
			return ErrRuntimeLineage
		}
		if reader.expectedSchemaVersion() == sqliteTier1ActiveVersion {
			// An unactivated v33 copy has neither activation nor authority.
			if tx.QueryRow("SELECT COALESCE((SELECT generation FROM tier1_writer_authority WHERE id=1),0)").Scan(&h.generation) != nil {
				return ErrRuntimeLineage
			}
		}
		h.Allocated = allocated
		if err := tx.QueryRow("SELECT lineage_id FROM ledger_lineage WHERE id=1").Scan(&h.lineage); err != nil {
			return err
		}
		if err := h.readAudit(tx, prefix); err != nil {
			return err
		}
		return h.readOperations(tx)
	})
	return h, err
}

// CompareRecoverySQLiteFiles is deliberately restricted to finalized disabled
// copies. The later evidence must be a separate export of the original ledger.
func CompareRecoverySQLiteFiles(ctx context.Context, restored, later string) (RecoveryComparison, error) {
	var report RecoveryComparison
	old, err := readRecoveryHistory(ctx, restored, "restored", 0)
	if err != nil {
		return report, err
	}
	var now recoveryHistory
	if later != "" {
		now, err = readRecoveryHistory(ctx, later, "archive", old.Sequence)
		if err != nil {
			return report, err
		}
		if old.lineage != now.lineage || old.history != now.prefix || !now.At.After(old.At) || now.Sequence < old.Sequence {
			return report, ErrRuntimeLineage
		}
		// An unchanged source journal cannot explain a new generation,
		// missing charge or identity swap with the same resource totals.
		if now.generation < old.generation || now.Sequence == old.Sequence &&
			(now.generation != old.generation || now.Allocated != old.Allocated ||
				!maps.Equal(now.items, old.items) || !maps.Equal(now.orphans, old.orphans)) {
			return report, ErrConflict
		}
		report.LaterGeneration = now.generation
		report.Later = &now.RecoveryPoint
	}
	report.RestoredGeneration = old.generation
	report.Snapshot = old.RecoveryPoint
	report.Writer = "unknown"
	report.Decision = "Keep disabled. Retain uncertain charges. Writer reviewer must verify fencing and newer operations. Host reviewer must reconcile full inventory, grants and ownership. Reconciled records describe historical agreement only. Deployment remains under #53."
	report.Counts = map[string]int{"missing": 0, "changed": 0, "unverified": 0, "reconciled": 0}
	report.Entries = []RecoveryDifference{}
	keys := map[string]bool{}
	for k := range old.items {
		keys[k] = true
	}
	for k := range now.items {
		keys[k] = true
	}
	for key := range keys {
		a, b := old.items[key], now.items[key]
		item := RecoveryDifference{Reference: key, Category: a.category, At: a.at, Before: a.state, After: b.state, Reviewer: "writer operator"}
		if item.At.IsZero() || (!b.at.IsZero() && b.at.Before(item.At)) {
			item.At = b.at
			item.Category = b.category
		}
		switch {
		case later == "":
			item.Classification = "unverified"
			item.After = "unknown"
		case a.state == "":
			item.Classification = "missing"
			item.Before = "absent from restore"
		case b.state == "":
			item.Classification = "missing"
			item.After = "absent from later export"
		case a != b:
			item.Classification = "changed"
		case a.terminal:
			item.Classification = "reconciled"
			item.Reviewer = "recovery reviewer"
		default:
			item.Classification = "unverified"
			item.Reviewer = "host and writer operators"
		}
		if item.Classification != "reconciled" && (report.Oldest == nil || item.At.Before(*report.Oldest)) {
			at := item.At
			report.Oldest = &at
		}
		report.Counts[item.Classification]++
		report.Entries = append(report.Entries, item)
	}
	sort.Slice(report.Entries, func(i, j int) bool {
		a, b := report.Entries[i], report.Entries[j]
		if a.At.Equal(b.At) {
			return a.Reference < b.Reference
		}
		return a.At.Before(b.At)
	})
	return report, nil
}
