//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"os"
)

// OfflineNativeDeleteAttempt identifies one local qualification record. It is
// not permission to contact an owner, and does not qualify snapshot restore.
type OfflineNativeDeleteAttempt struct {
	PermitID, LineageID, OwnerIncarnation, IntentDigest, RequestDigest string
	DomainBindingSequence, RecordSequence                              int64
}

// PrepareNativeRetirementDispatchAttempt records an exact DELETE attempt in
// the original offline ledger. The returned flag denotes only a confirmed fresh
// local commit. It must never be used as a lease or dispatch permission; this
// ledger cannot detect rollback within the same lineage.
func (s *SQLiteStore) PrepareNativeRetirementDispatchAttempt(ctx context.Context, owner NativeOwnerAuthority, lineage, permit, intentDigest, requestDigest, incarnation string) (OfflineNativeDeleteAttempt, bool, error) {
	var out OfflineNativeDeleteAttempt
	fresh := false
	if s == nil || !s.initialized || s.runtimeFile == nil || s.RuntimeLineageBound() || s.expectedSchemaVersion() != sqliteCurrentVersion || ctx == nil || ctx.Err() != nil ||
		!bindingFingerprint(lineage) || !bindingFingerprint(intentDigest) || !bindingFingerprint(requestDigest) || !bindingFingerprint(incarnation) {
		return out, false, ErrRetirementAuthority
	}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		info, err := os.Lstat(s.path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || !os.SameFile(info, s.runtimeFile) {
			return ErrRetirementAuthority
		}
		var application int
		var storedLineage, kind string
		if tx.QueryRow("PRAGMA application_id").Scan(&application) != nil || application != 0x47434331 ||
			tx.QueryRow("SELECT lineage_id,runtime_kind FROM ledger_lineage WHERE id=1").Scan(&storedLineage, &kind) != nil ||
			storedLineage != lineage || kind != "offline" || !preparedGuardedStockTier1(tx) {
			return ErrRetirementAuthority
		}
		if _, exact := offlineNativeDeleteAttemptCatalog(tx); !exact {
			return ErrRetirementAuthority
		}
		intent, hash, err := nativeRetirementIntent(tx, permit)
		if err != nil || hash != intentDigest {
			return ErrRetirementAuthority
		}
		now := s.now()
		if err := nativeRetirementCurrent(tx, intent, now); err != nil {
			return err
		}
		expected, err := NativeRetirementRequestDigest(intent, NativeRetireDelete)
		if err != nil || expected != requestDigest {
			return ErrRetirementAuthority
		}
		env, _, err := nativeEnvelopeRecord(tx, permit)
		if err != nil {
			return err
		}
		bound, err := nativeOwnerEpochRecordTx(tx, env.DomainBindingSequence)
		if err != nil || bound.OwnerIncarnation != incarnation || bound.DomainID != intent.DomainID || bound.PolicyDigest != intent.PolicyDigest ||
			owner.leaf != bound.OwnerClientLeaf || !now.Before(owner.expires) {
			return ErrRetirementAuthority
		}
		stop, err := nativeRetirementClaimByStep(tx, permit, NativeRetireStop)
		if err != nil {
			return err
		}
		if _, err := nativeRetirementReceipt(tx, stop.ID, "succeeded"); err != nil {
			return err
		}
		key := permit + ":" + NativeRetireDelete
		var claimed bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM native_retirement_claims WHERE permit_id=? AND step='delete') OR EXISTS(SELECT 1 FROM audit WHERE kind='native_retirement_claimed' AND request_key=?)", permit, key).Scan(&claimed); err != nil {
			return err
		}
		if claimed {
			return ErrNativeOperationClaimed
		}
		const auditKind = "offline_native_delete_attempted"
		want := OfflineNativeDeleteAttempt{PermitID: permit, LineageID: lineage, OwnerIncarnation: incarnation, IntentDigest: intentDigest, RequestDigest: requestDigest, DomainBindingSequence: env.DomainBindingSequence}
		var saved OfflineNativeDeleteAttempt
		err = tx.QueryRow("SELECT permit_id,lineage_id,owner_incarnation,intent_digest,request_digest,domain_binding_sequence,record_sequence FROM offline_native_delete_attempts WHERE permit_id=?", permit).
			Scan(&saved.PermitID, &saved.LineageID, &saved.OwnerIncarnation, &saved.IntentDigest, &saved.RequestDigest, &saved.DomainBindingSequence, &saved.RecordSequence)
		if err == nil {
			want.RecordSequence = saved.RecordSequence
			if saved != want || !nativeAuditMatches(tx, saved.RecordSequence, auditKind, key) {
				return ErrRetirementAuthority
			}
			out = saved
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var audited bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE kind=? AND request_key=?)", auditKind, key).Scan(&audited); err != nil {
			return err
		}
		if audited {
			return ErrRetirementAuthority
		}
		want.RecordSequence, err = nativeAuditSequence(tx, auditKind, key, now)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO offline_native_delete_attempts(permit_id,lineage_id,domain_binding_sequence,owner_incarnation,intent_digest,request_digest,record_sequence) VALUES(?,?,?,?,?,?,?)",
			permit, lineage, want.DomainBindingSequence, incarnation, intentDigest, requestDigest, want.RecordSequence); err != nil {
			return err
		}
		out, fresh = want, true
		return nil
	})
	if err != nil {
		return OfflineNativeDeleteAttempt{}, false, err
	}
	return out, fresh, nil
}
