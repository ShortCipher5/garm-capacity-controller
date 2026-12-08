//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

const tier1GatewayCreateKind = "gateway_create"

// ErrTier1HistoricalGatewayCreate means only that the exact original CREATE
// result was durably recorded. It does not assert present runner liveness.
var ErrTier1HistoricalGatewayCreate = errors.New("historical Tier 1 CREATE; use exact original recovery")

// Tier1GatewayCreateIdentity is a non-secret request fingerprint input. The
// command digest is the same normalized digest used by guarded CREATE, with
// provider scope included separately to prevent a substituted authority.
type Tier1GatewayCreateIdentity struct {
	Authority          StockProviderAuthority `json:"authority"`
	RunnerName         string                 `json:"runner_name"`
	StockCommandDigest string                 `json:"stock_command_digest"`
}

// Tier1GatewayCreateOperationID preserves the gateway's original wire namespace.
// Controller and pool are taken from the exact activated provider authority,
// and runnerName is the exact bootstrap name used by the lower stock request.
// NUL separators cannot occur inside a component.
func Tier1GatewayCreateOperationID(authority StockProviderAuthority, runnerName string) string {
	for _, part := range []string{authority.Controller, authority.PoolID, runnerName} {
		if part == "" || len(part) > 512 || strings.ContainsAny(part, "\x00\r\n") {
			return ""
		}
	}
	return evidenceDigest([]byte("tier1-op-id/v1\x00gw-create\x00" + authority.Controller + "\x00" + authority.PoolID + "\x00" + runnerName))
}

func (i Tier1GatewayCreateIdentity) digest() string {
	if i.RunnerName == "" || len(i.RunnerName) > 512 || strings.ContainsAny(i.RunnerName, "\x00\r\n") ||
		!nonZeroDigest(i.StockCommandDigest) {
		return ""
	}
	raw, err := json.Marshal(i)
	if err != nil {
		return ""
	}
	return evidenceDigest(append([]byte("tier1-gateway-create/v1\x00"), raw...))
}

// Tier1GatewayCreateAttempt is a process-local completion capability for
// the transaction that first admitted this operation. Its copies share
// one use. The durable pending row, not this value, fences dispatch.
type Tier1GatewayCreateAttempt struct{ state *tier1GatewayCreateAttempt }

type tier1GatewayCreateAttempt struct {
	store     *SQLiteStore
	env       Tier1WriterEnvelope
	subject   Tier1GatewayCreateIdentity
	createdAt time.Time
	used      atomic.Bool
}

func tier1GatewayCreateAuthorized(act Tier1ActivationRecord, auth Tier1WriterAuthorityState, env Tier1WriterEnvelope, id Tier1GatewayCreateIdentity) error {
	if auth.Status != "active" {
		return ErrTier1NotActivated
	}
	if env.Generation != auth.Generation || !tier1RoleAuthorized(act, Tier1RoleGateway, env.CallerFingerprint) {
		return ErrTier1WriterAuthority
	}
	for _, scope := range act.Spec.Scopes {
		if scope.Authority == id.Authority {
			return nil
		}
	}
	return ErrTier1WriterAuthority
}

type tier1GatewayCreateJournalRow struct {
	operationID, role, caller, kind, digest, state, response, hash, created, completed string
	generation                                                                         uint64
	audit                                                                              sql.NullInt64
	expectedSeq                                                                        int64
}

const tier1GatewayCreateSelect = `SELECT operation_id,generation,role,caller_fingerprint,op_kind,request_digest,
 state,response_json,response_hash,audit_sequence,created_at,completed_at,expected_sequence
 FROM tier1_writer_operations`

func (a *tier1GatewayCreateJournalRow) scan(scanner interface{ Scan(...any) error }) error {
	return scanner.Scan(&a.operationID, &a.generation, &a.role, &a.caller, &a.kind, &a.digest, &a.state,
		&a.response, &a.hash, &a.audit, &a.created, &a.completed, &a.expectedSeq)
}

func (a tier1GatewayCreateJournalRow) matches(env Tier1WriterEnvelope) bool {
	return a.operationID == env.OperationID && a.generation == env.Generation && a.role == string(env.Role) &&
		a.caller == env.CallerFingerprint && a.kind == env.OpKind && a.digest == env.RequestDigest && a.expectedSeq == 0
}

func (a tier1GatewayCreateJournalRow) pending() bool {
	return a.state == "pending" && a.response == "{}" && a.hash == evidenceDigest([]byte("{}")) &&
		a.completed == "" && !a.audit.Valid
}

type tier1GatewayCreateHistoricalReceipt struct {
	OriginalHandle string `json:"original_handle"`
}

func (a tier1GatewayCreateJournalRow) historical() bool {
	if a.state != "committed" || len(a.response) > 1024 || a.completed == "" || !a.audit.Valid ||
		a.hash != evidenceDigest([]byte(a.response)) {
		return false
	}
	var receipt tier1GatewayCreateHistoricalReceipt
	if json.Unmarshal([]byte(a.response), &receipt) != nil {
		return false
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || string(canonical) != a.response {
		return false
	}
	_, err = stockhandle.Parse(receipt.OriginalHandle)
	return err == nil
}

func (a tier1GatewayCreateJournalRow) hasOriginal(original string) bool {
	raw, err := json.Marshal(tier1GatewayCreateHistoricalReceipt{OriginalHandle: original})
	return err == nil && string(raw) == a.response
}

// BeginActiveTier1GatewayCreate commits a durable pending envelope before the
// only admitted caller may invoke native CREATE. Neither an identical retry,
// an altered request, nor restart gives another caller a dispatch capability.
func (s *SQLiteStore) BeginActiveTier1GatewayCreate(ctx context.Context, opID string, generation uint64, caller string, id Tier1GatewayCreateIdentity, pressure ...*Tier1PlacementPressure) (Tier1GatewayCreateAttempt, error) {
	var none Tier1GatewayCreateAttempt
	env := Tier1WriterEnvelope{OperationID: opID, Generation: generation, Role: Tier1RoleGateway,
		CallerFingerprint: caller, OpKind: tier1GatewayCreateKind, RequestDigest: id.digest()}
	if s == nil || ctx == nil || ctx.Err() != nil || !s.ActiveTier1WriterBound() || s.writerAuthorityID == "" || validateWriterEnvelope(env) != nil {
		return none, ErrTier1WriterAuthority
	}
	if opID != Tier1GatewayCreateOperationID(id.Authority, id.RunnerName) {
		return none, ErrTier1OperationConflict
	}
	var created time.Time
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		if err != nil {
			return err
		}
		if err := tier1GatewayCreateAuthorized(act, auth, env, id); err != nil {
			return err
		}
		if act.Spec.GuardsDirPool(id.Authority.PoolID) {
			return ErrGuardedDirLifecycle
		}
		var prior tier1GatewayCreateJournalRow
		switch err := prior.scan(tx.QueryRowContext(ctx, tier1GatewayCreateSelect+" WHERE operation_id=?", opID)); {
		case err == nil:
			if !prior.matches(env) {
				return ErrTier1OperationConflict
			}
			if prior.pending() {
				return ErrUncertain
			}
			if prior.historical() {
				return ErrTier1HistoricalGatewayCreate
			}
			return ErrTier1OperationConflict
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		created = s.now().UTC()
		if created.IsZero() || ctx.Err() != nil {
			return ErrUncertain
		}
		if err := checkTier1PlacementPressureTx(tx, act, auth, id.Authority, s.now, pressure); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO tier1_writer_operations(
 operation_id,generation,role,caller_fingerprint,op_kind,request_digest,
 expected_sequence,state,response_json,response_hash,audit_sequence,created_at,completed_at
 ) VALUES(?,?,?,?,?,?,0,'pending','{}',?,NULL,?,'')`,
			opID, generation, string(Tier1RoleGateway), caller, tier1GatewayCreateKind, env.RequestDigest,
			evidenceDigest([]byte("{}")), created.Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
		return checkTier1PlacementPressureFresh(s.now(), pressure)
	})
	if err != nil {
		return none, err
	}
	if ctx.Err() != nil {
		// The transaction can be committed even when the HTTP caller was
		// canceled. Do not admit dispatch; keep the durable pending row.
		return none, ErrUncertain
	}
	return Tier1GatewayCreateAttempt{state: &tier1GatewayCreateAttempt{
		store: s, env: env, subject: id, createdAt: created,
	}}, nil
}

// CompleteActiveTier1GatewayCreate seals the original non-secret handle after
// the admitted native call succeeds, using the same immutable pending row.
// Neither an unverified reply nor a different handle can complete the row.
func (s *SQLiteStore) CompleteActiveTier1GatewayCreate(ctx context.Context, attempt Tier1GatewayCreateAttempt, original string) (int64, error) {
	a := attempt.state
	if a == nil || a.store != s || s == nil || ctx == nil || ctx.Err() != nil || !s.ActiveTier1WriterBound() || s.writerAuthorityID == "" ||
		a.env.OperationID != Tier1GatewayCreateOperationID(a.subject.Authority, a.subject.RunnerName) || !a.used.CompareAndSwap(false, true) {
		return 0, ErrUncertain
	}
	var seq int64
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		if err != nil {
			return err
		}
		if err := tier1GatewayCreateAuthorized(act, auth, a.env, a.subject); err != nil {
			return err
		}
		var row tier1GatewayCreateJournalRow
		if err := row.scan(tx.QueryRowContext(ctx, tier1GatewayCreateSelect+" WHERE operation_id=?", a.env.OperationID)); err != nil {
			return err
		}
		if !row.matches(a.env) || !row.pending() || row.created != a.createdAt.Format(time.RFC3339Nano) {
			return ErrUncertain
		}
		seq, err = s.sealTier1GatewayCreateTx(ctx, tx, auth, row, a.subject, original)
		return err
	})
	if err != nil {
		return 0, err
	}
	return seq, nil
}

// ReconcileActiveTier1GatewayCreate records the already recovered original on
// the existing exact recovery path. It performs no native action or redispatch.
// The lower guarded lineage must independently prove the original. Recovery
// addresses only this subject's canonical CREATE operation ID, with no search
// for other rows that happen to carry the same request digest.
func (s *SQLiteStore) ReconcileActiveTier1GatewayCreate(ctx context.Context, generation uint64, caller string, id Tier1GatewayCreateIdentity, original string) error {
	env := Tier1WriterEnvelope{OperationID: Tier1GatewayCreateOperationID(id.Authority, id.RunnerName),
		Generation: generation, Role: Tier1RoleGateway, CallerFingerprint: caller,
		OpKind: tier1GatewayCreateKind, RequestDigest: id.digest()}
	if s == nil || ctx == nil || ctx.Err() != nil || !s.ActiveTier1WriterBound() || s.writerAuthorityID == "" ||
		validateWriterEnvelope(env) != nil {
		return ErrTier1WriterAuthority
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		if err != nil {
			return err
		}
		if err := tier1GatewayCreateAuthorized(act, auth, env, id); err != nil {
			return err
		}
		var row tier1GatewayCreateJournalRow
		switch err := row.scan(tx.QueryRowContext(ctx, tier1GatewayCreateSelect+" WHERE operation_id=?", env.OperationID)); {
		case errors.Is(err, sql.ErrNoRows):
			// Legacy exact recovery stays read-only. There is no canonical
			// operation to complete; an alternate ID is never adopted.
			return nil
		case err != nil:
			return err
		}
		if !row.matches(env) {
			return ErrTier1OperationConflict
		}
		if row.historical() {
			if !row.hasOriginal(original) {
				return ErrTier1OperationConflict
			}
			return nil
		}
		if !row.pending() {
			return ErrUncertain
		}
		_, err = s.sealTier1GatewayCreateTx(ctx, tx, auth, row, id, original)
		return err
	})
}

func (s *SQLiteStore) sealTier1GatewayCreateTx(ctx context.Context, tx *sql.Tx, auth Tier1WriterAuthorityState,
	row tier1GatewayCreateJournalRow, id Tier1GatewayCreateIdentity, original string) (int64, error) {
	handle, err := stockhandle.Parse(original)
	if err != nil {
		return 0, ErrUncertain
	}
	created, err := time.Parse(time.RFC3339Nano, row.created)
	if err != nil || created.IsZero() || created.UTC().Format(time.RFC3339Nano) != row.created {
		return 0, ErrUncertain
	}
	physical, err := guardedStockPhysicalBindingTx(tx, id.Authority, handle)
	if err != nil || physical.NativeName != id.RunnerName || physical.RecordedAt.Before(created) {
		return 0, ErrUncertain
	}
	intent, err := guardedStockCreateIntentTx(tx, physical.RequestKey)
	if err != nil || intent.Authority != id.Authority || intent.PermitID != physical.PermitID ||
		intent.NativeName != id.RunnerName || intent.CommandDigest != id.StockCommandDigest || intent.BoundAt.Before(created) {
		return 0, ErrUncertain
	}
	now := s.now().UTC()
	if now.Before(physical.RecordedAt) || now.Before(intent.BoundAt) || ctx.Err() != nil {
		return 0, ErrUncertain
	}
	response, err := json.Marshal(tier1GatewayCreateHistoricalReceipt{OriginalHandle: handle.String()})
	if err != nil {
		return 0, ErrUncertain
	}
	var seq int64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(max(sequence),0) FROM audit").Scan(&seq); err != nil {
		return 0, err
	}
	at := now.Format(time.RFC3339Nano)
	res, err := tx.ExecContext(ctx, `UPDATE tier1_writer_operations
 SET state='committed',response_json=?,response_hash=?,audit_sequence=?,completed_at=?
 WHERE operation_id=? AND generation=? AND role=? AND caller_fingerprint=? AND op_kind=?
 AND request_digest=? AND expected_sequence=0 AND state='pending' AND created_at=?
 AND response_json='{}' AND response_hash=? AND audit_sequence IS NULL AND completed_at=''`,
		string(response), evidenceDigest(response), seq, at, row.operationID, row.generation, row.role,
		row.caller, row.kind, row.digest, row.created, evidenceDigest([]byte("{}")))
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return 0, ErrUncertain
	}
	if seq > auth.LastOperationSeq {
		if _, err := tx.ExecContext(ctx, "UPDATE tier1_writer_authority SET last_operation_seq=?,updated_at=? WHERE id=1", seq, at); err != nil {
			return 0, err
		}
	}
	return seq, nil
}
