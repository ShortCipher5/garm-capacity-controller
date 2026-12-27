package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
)

// ExportActiveBackup uses a separate read-only handle. Never borrow the
// writer's single connection for the duration of an online backup.
func (s *SQLiteStore) ExportActiveBackup(ctx context.Context, path string, limit int64) error {
	if !s.ActiveTier1WriterBound() || s.runtimePathCheck() != nil || s.closed.Load() || s.poisoned.Load() {
		return ErrDenied
	}
	var size int64
	if s.readTransaction(ctx, func(tx *sql.Tx) error {
		return tx.QueryRow("SELECT page_count*page_size FROM pragma_page_count,pragma_page_size").Scan(&size)
	}) != nil || size <= 0 || size > limit {
		return ErrDenied
	}
	if err := sqliteExportFileLimited(ctx, s.path, path, "backup_created", limit); err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() > limit || s.runtimePathCheck() != nil || s.closed.Load() || s.poisoned.Load() {
		return ErrDenied
	}
	return nil
}

type SetEvidence struct {
	Lineage    string        `json:"-"`
	Site       string        `json:"site"`
	Schema     int           `json:"schema"`
	Generation uint64        `json:"generation"`
	Point      RecoveryPoint `json:"point"`
	Pending    int           `json:"pending_operations"`
	Operations int           `json:"writer_operations"`
	Reviews    int           `json:"operator_records"`
}

// InspectSetLedger accepts only standalone exports of the active schema.
// The policy is reconstructed from that same disabled copy.
func InspectSetLedger(ctx context.Context, path string) (SetEvidence, []byte, error) {
	var v SetEvidence
	var config []byte
	h, err := readRecoveryHistory(ctx, path, "archive", 0)
	if err != nil {
		return v, nil, err
	}
	s, err := recoveryReader(path, true)
	if err != nil || s.expectedSchemaVersion() != sqliteTier1ActiveVersion {
		return v, nil, ErrDenied
	}
	v.Lineage = h.lineage
	v.Schema, v.Point, v.Site = sqliteTier1ActiveVersion, h.RecoveryPoint, RecoverySite(h.lineage)
	err = s.readTransaction(ctx, func(tx *sql.Tx) error {
		var payload string
		if tx.QueryRow("SELECT generation FROM tier1_writer_authority WHERE id=1 AND status='active'").Scan(&v.Generation) != nil ||
			tx.QueryRow("SELECT payload FROM tier1_active_activations WHERE id=1").Scan(&payload) != nil {
			return ErrDenied
		}
		var act Tier1ActivationSpec
		if json.Unmarshal([]byte(payload), &act) != nil || act.LineageID != h.lineage || applyEnrolledScopes(tx, &act) != nil || applyBirthPromotions(tx, &act) != nil {
			return ErrDenied
		}
		if _, e := billingVersions(tx); e != nil {
			return e
		}
		if _, e := loanCatalog(tx); e != nil {
			return e
		}
		exists, e := operatorJournal.check(tx, false)
		if e != nil {
			return e
		}
		var required int
		if tx.QueryRow("SELECT count(*) FROM audit WHERE kind IN ('runner_recovery','maintenance','team_request','team_case','team_mapping','team_policy','sizing','fleet_document','diagnostic_export','advice','prediction','policy_trial','slot_budget','retention','bulk','upgrade')").Scan(&required) != nil {
			return ErrConflict
		}
		if required > 0 && !exists {
			return ErrConflict
		}
		if exists {
			var bad int
			if tx.QueryRow("SELECT count(*),count(*) FILTER(WHERE a.sequence IS NULL OR a.kind!=j.kind OR a.request_key!=j.operation OR j.generation>? OR NOT json_valid(CAST(j.document AS TEXT))) FROM operator_journal j LEFT JOIN audit a ON j.seq=a.sequence", v.Generation).Scan(&v.Reviews, &bad) != nil || bad != 0 || v.Reviews < required {
				return ErrConflict
			}
		}
		if _, err := birthLaneOperations.check(tx, false); err != nil {
			return err
		}
		var lanes bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='guarded_dir_lane_reservations')").Scan(&lanes) != nil {
			return ErrConflict
		}
		if lanes {
			rows, e := tx.Query("SELECT " + dirLaneReservationCols + " FROM guarded_dir_lane_reservations")
			if e != nil {
				return e
			}
			for rows.Next() {
				r, e := scanDirLaneReservation(rows)
				if e != nil || reservationOperation(tx, r) == "" {
					rows.Close()
					return ErrConflict
				}
			}
			if rows.Close() != nil || rows.Err() != nil {
				return ErrConflict
			}
		}
		for _, table := range []string{"tier1_writer_operations", "tier1_birth_lane_operations"} {
			var n int
			if tx.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name=?", table).Scan(&n) != nil {
				return ErrConflict
			}
			if n == 0 && table == "tier1_birth_lane_operations" {
				continue
			}
			rows, e := tx.Query("SELECT generation,state,response_json,response_hash,audit_sequence FROM " + table)
			if e != nil {
				return e
			}
			for rows.Next() {
				var gen uint64
				var state, response, hash string
				var seq sql.NullInt64
				if rows.Scan(&gen, &state, &response, &hash, &seq) != nil || gen > v.Generation || evidenceDigest([]byte(response)) != hash || seq.Valid && seq.Int64 > v.Point.Sequence {
					rows.Close()
					return ErrConflict
				}
				v.Operations++
				if state == "pending" {
					v.Pending++
				}
			}
			if rows.Close() != nil || rows.Err() != nil {
				return ErrConflict
			}
		}
		export, e := fleetExportTx(tx, act, v.Generation)
		if e != nil {
			return e
		}
		config, e = json.Marshal(export.Current)
		return e
	})
	return v, config, err
}
func (s *SQLiteStore) RecoveryHead(ctx context.Context) (int64, error) {
	var n int64
	err := s.readTransaction(ctx, func(tx *sql.Tx) error { return tx.QueryRow("SELECT max(sequence) FROM audit").Scan(&n) })
	return n, err
}
func RecoverySite(lineage string) string { return fleetHash([]string{"backup/v1", lineage}) }
