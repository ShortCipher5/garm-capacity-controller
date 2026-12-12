package admission

import (
	"context"
	"database/sql"
)

type FleetPolicyReceipt struct {
	OperationID   string `json:"operation_id"`
	Generation    uint64 `json:"generation"`
	AuditSequence int64  `json:"audit_sequence"`
	Kind          string `json:"kind"`
}

// ReadFleetPolicyReceipt authenticates the current generation in the same
// read transaction as the original committed outcome. The caller's digest
// is derived from the operator leaf presented over verified mTLS.
func (s *SQLiteStore) ReadFleetPolicyReceipt(ctx context.Context, generation uint64, caller, id string) (FleetPolicyReceipt, error) {
	var result FleetPolicyReceipt
	if !s.ActiveTier1WriterBound() || !nonZeroDigest(id) {
		return result, ErrDenied
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil {
			return err
		}
		if auth.Generation != generation || !tier1RoleAuthorized(act, Tier1RoleOperator, caller) {
			return ErrTier1WriterAuthority
		}
		var body, hash string
		err = tx.QueryRowContext(ctx, `SELECT operation_id,generation,audit_sequence,op_kind,response_json,response_hash
			FROM tier1_writer_operations WHERE operation_id=? AND generation=? AND role=? AND caller_fingerprint=?
			AND state='committed' AND op_kind IN ('enable_commissioned_pool','replace_broker_policy','mutate_size_profile','mutate_host_policy','mutate_repository_claims','remap_active_pool_profile','enroll_active_scope','detach_active_scope')`, id, generation, Tier1RoleOperator, caller).
			Scan(&result.OperationID, &result.Generation, &result.AuditSequence, &result.Kind, &body, &hash)
		if err == nil && (result.AuditSequence <= 0 || evidenceDigest([]byte(body)) != hash) {
			return ErrUncertain
		}
		return err
	})
	if err != nil {
		return FleetPolicyReceipt{}, err
	}
	return result, nil
}
