package admission

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var ErrDispatchClaimed = errors.New("dispatch intent already exists; no new permit")
var ErrDispatchUnknown = errors.New("dispatch outcome unknown; allocation remains charged")

const sqliteDispatchSchema = `
CREATE TABLE dispatches (
 reservation_key TEXT PRIMARY KEY NOT NULL REFERENCES reservations(request_key),
 permit_id TEXT UNIQUE NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('intent','submitted','confirmed','unknown')),
 operation_id TEXT NOT NULL, resource_id TEXT NOT NULL,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
) STRICT;
PRAGMA user_version=2;
`

// DispatchPermit can only be constructed by a successful new ClaimDispatch.
// Copying a permit is not permission to invoke an external operation again.
// A gateway should use ExecuteDispatch, which owns the one-shot callback.
type DispatchPermit struct {
	key string
	id  string
}

func (p DispatchPermit) ReservationKey() string { return p.key }
func (p DispatchPermit) ID() string             { return p.id }

type DispatchRecord struct {
	HostBindingSequence         int64
	OriginalPreparationSequence int64
	StockProviderSequence       int64
	ReservationKey              string
	State                       string
	OperationID                 string
	ResourceID                  string
	CreatedAt                   time.Time
	UpdatedAt                   time.Time
}

// DispatchReceipt contains bounded identifiers only, never bootstrap payloads,
// credentials, full response bodies, URL query strings or provider errors.
type DispatchReceipt struct {
	State       string
	OperationID string
	ResourceID  string
}

func dispatchRecord(tx *sql.Tx, key string) (DispatchRecord, string, error) {
	var record DispatchRecord
	var permit, created, updated string
	err := tx.QueryRow("SELECT reservation_key,permit_id,state,operation_id,resource_id,created_at,updated_at,COALESCE(host_binding_sequence,0),COALESCE(original_preparation_sequence,0),COALESCE(stock_provider_sequence,0) FROM dispatches WHERE reservation_key=?", key).Scan(&record.ReservationKey, &permit, &record.State, &record.OperationID, &record.ResourceID, &created, &updated, &record.HostBindingSequence, &record.OriginalPreparationSequence, &record.StockProviderSequence)
	if err != nil {
		return DispatchRecord{}, "", err
	}
	record.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return DispatchRecord{}, "", err
	}
	record.UpdatedAt, err = time.Parse(time.RFC3339Nano, updated)
	return record, permit, err
}

// ClaimDispatch serializes admission state and dispatch intent. It rechecks
// current readiness/health/budgets, not merely the old reservation receipt.
// Existing intent never produces a second permit, including after restart.
func (s *SQLiteStore) ClaimDispatch(ctx context.Context, req Request) (*DispatchPermit, error) {
	return s.claimDispatch(ctx, req, nil, nil, nil, nil)
}

// ClaimDispatchBound additionally checks the gateway's exact immutable backend
// binding in the same transaction that grants the one-shot dispatch permit.
func (s *SQLiteStore) ClaimDispatchBound(ctx context.Context, req Request, binding HostBinding) (*DispatchPermit, error) {
	if !validHostBinding(binding) || binding.Sequence <= 0 || binding.Host != req.Host {
		return nil, ErrHostBinding
	}
	return s.claimDispatch(ctx, req, &binding, nil, nil, nil)
}
func (s *SQLiteStore) claimDispatch(ctx context.Context, req Request, binding *HostBinding, plan *ExecutionPlan, prepared *preparedDispatch, stock *stockProviderOrigin) (*DispatchPermit, error) {
	return s.claimDispatchMode(ctx, req, binding, plan, prepared, stock, false)
}

func (s *SQLiteStore) claimDispatchMode(ctx context.Context, req Request, binding *HostBinding, plan *ExecutionPlan, prepared *preparedDispatch, stock *stockProviderOrigin, offlineHandle bool) (*DispatchPermit, error) {
	var permit *DispatchPermit
	var outcome error
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		if offlineHandle && (!s.permitsGuardedTier1Store() || stock == nil || prepared != nil || plan == nil || binding == nil ||
			!s.preparedStockDispatchForStore(tx)) {
			return ErrStockCreateHandle
		}
		deny := func(kind string, reason error) error {
			outcome = reason
			return sqliteAudit(tx, kind, "", s.now())
		}
		config, ready, epoch, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		reservations, err := sqliteReservations(tx)
		if err != nil {
			return err
		}
		if !validRequest(req) {
			return deny("dispatch_denied_invalid_request", ErrDenied)
		}
		if s.runtimeID != "" && (plan == nil || binding == nil) {
			return deny("dispatch_denied_unplanned_runtime", ErrExecutionPlan)
		}
		if cancelled, err := cancellationRecord(tx, req.Key); err == nil {
			if cancelled.Request != req {
				return deny("dispatch_denied_cancelled_identity_conflict", ErrConflict)
			}
			return deny("dispatch_denied_cancelled_request", ErrCancelled)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		reservation, exists := reservations[req.Key]
		if !validRequest(req) || !exists {
			return deny("dispatch_denied_missing_reservation", ErrDenied)
		}
		if reservation.Request != req {
			return deny("dispatch_denied_identity_conflict", ErrConflict)
		}
		if plan != nil {
			stored, err := executionPlanRecord(tx, req.Key)
			if err != nil || binding == nil || stored.Request != req || stored.HostBindingSequence != binding.Sequence {
				return deny("dispatch_denied_execution_plan", ErrExecutionPlan)
			}
			a, errA := json.Marshal(stored)
			b, errB := json.Marshal(plan)
			if errA != nil || errB != nil || string(a) != string(b) {
				return deny("dispatch_denied_execution_plan", ErrExecutionPlan)
			}
		}
		if prepared != nil && stock != nil {
			return deny("dispatch_denied_mixed_origin", ErrStockProviderOrigin)
		}
		var stockSequence any
		if plan != nil {
			if err := checkStockProviderOrigin(tx, *plan, stock); err != nil {
				return deny("dispatch_denied_stock_origin", err)
			}
		} else if stock != nil {
			return deny("dispatch_denied_stock_plan", ErrStockProviderOrigin)
		}
		if stock != nil {
			var seq int64
			if err := tx.QueryRow("SELECT record_sequence FROM stock_provider_origins WHERE request_key=?", req.Key).Scan(&seq); err != nil {
				return err
			}
			stockSequence = seq
		}
		if s.runtimeID != "" && prepared == nil && stock == nil {
			return deny("dispatch_denied_missing_original_preparation", ErrOriginalPreparation)
		}
		if prepared != nil {
			if err := sqlitePreparedDispatch(tx, req, binding, plan, prepared, s.now(), config.MaxObservationAge); err != nil {
				return deny("dispatch_denied_original_preparation", err)
			}
		}
		if _, _, err := dispatchRecord(tx, req.Key); err == nil {
			return deny("dispatch_replay_blocked", ErrDispatchClaimed)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if prepared != nil && (!prepared.Row.CreationEligible || !prepared.Row.PreparationShape) {
			return deny("dispatch_denied_source_row_state", ErrOriginalPreparation)
		}
		if binding != nil {
			stored, err := scanHostBinding(tx.QueryRow("SELECT host,server_key,origin,scope,server_name,server_version,bound_sequence,bound_at FROM host_bindings WHERE host=?", req.Host).Scan)
			if err != nil || !stored.Matches(*binding) || stored.Sequence != binding.Sequence {
				return deny("dispatch_denied_host_binding", ErrHostBinding)
			}
		}
		if !ready || epoch == int64(1<<63-1) {
			return deny("dispatch_denied_reconciliation", ErrReconciliation)
		}
		if !sqliteObservationsFresh(config, s.now()) {
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='' WHERE id=1"); err != nil {
				return err
			}
			return deny("dispatch_denied_freshness", ErrReconciliation)
		}
		host, hostOK := config.Hosts[req.Host]
		pool, poolOK := config.Pools[req.Pool]
		if !hostOK || !poolOK || !contains(pool.Hosts, req.Host) || host.Mode != "enabled" || !host.Healthy || reservation.State != "creating" {
			return deny("dispatch_denied_host_or_state", ErrDenied)
		}
		inventory, err := sqliteInventory(tx)
		if err != nil {
			return err
		}
		for _, resource := range inventory {
			if resource.ReservationKey == req.Key {
				return deny("dispatch_denied_existing_resource", ErrDispatchClaimed)
			}
		}
		released, err := sqliteReleasedKeys(tx)
		if err != nil {
			return err
		}
		allocated, err := sqliteAllocationsWithGrants(tx, config, reservations, inventory, released)
		if err != nil {
			return err
		}
		if !fits(allocated.Global, Resources{}, config.Global) || !fits(allocated.Hosts[req.Host], Resources{}, host.Budget) || !fits(allocated.Pools[req.Pool], Resources{}, pool.Budget) {
			return deny("dispatch_denied_overcommit", ErrDenied)
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		id := hex.EncodeToString(nonce[:])
		at := s.now().UTC().Format(time.RFC3339Nano)
		var bindingSequence, originalSequence any
		if prepared != nil {
			originalSequence = prepared.Receipt.RecordSequence
		}
		if binding != nil {
			bindingSequence = binding.Sequence
		}
		if _, err := tx.Exec("INSERT INTO dispatches(reservation_key,permit_id,state,operation_id,resource_id,created_at,updated_at,host_binding_sequence,original_preparation_sequence,stock_provider_sequence,grant_accounting_version) VALUES(?,?,'intent','','',?,?,?,?,?,27)", req.Key, id, at, at, bindingSequence, originalSequence, stockSequence); err != nil {
			return err
		}
		if err := sqliteAudit(tx, "dispatch_claimed", req.Key, s.now()); err != nil {
			return err
		}
		permit = &DispatchPermit{key: req.Key, id: id}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return permit, outcome
}

func validDispatchIdentity(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
		for _, r := range part {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
				return false
			}
		}
	}
	return true
}

func validOperationID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i, r := range value {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if r != '-' {
				return false
			}
		} else if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// RecordDispatchOutcome cannot authorize another external attempt or release
// capacity. Confirmed results cannot be downgraded, and identities cannot change.
func (s *SQLiteStore) RecordDispatchOutcome(ctx context.Context, permit DispatchPermit, receipt DispatchReceipt) error {
	if !validDispatchOutcome(permit, receipt) {
		return ErrConflict
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		return s.recordDispatchOutcomeTx(tx, permit, receipt)
	})
}

func validDispatchOutcome(permit DispatchPermit, receipt DispatchReceipt) bool {
	if permit.key == "" || permit.id == "" || (receipt.State != "submitted" && receipt.State != "confirmed" && receipt.State != "unknown") {
		return false
	}
	if receipt.State != "unknown" && (!validOperationID(receipt.OperationID) || !validDispatchIdentity(receipt.ResourceID)) {
		return false
	}
	if receipt.OperationID != "" && !validOperationID(receipt.OperationID) {
		return false
	}
	if receipt.ResourceID != "" && !validDispatchIdentity(receipt.ResourceID) {
		return false
	}
	return true
}

// recordDispatchOutcomeTx only updates the exact original dispatch. The caller
// must have validated the outcome and own the existing write transaction.
func (s *SQLiteStore) recordDispatchOutcomeTx(tx *sql.Tx, permit DispatchPermit, receipt DispatchReceipt) error {
	current, id, err := dispatchRecord(tx, permit.key)
	if err != nil {
		return err
	}
	if id != permit.id || (current.State == "confirmed" && receipt.State != "confirmed") {
		return ErrConflict
	}
	if current.OperationID != "" && receipt.OperationID != "" && current.OperationID != receipt.OperationID {
		return ErrConflict
	}
	if current.ResourceID != "" && receipt.ResourceID != "" && current.ResourceID != receipt.ResourceID {
		return ErrConflict
	}
	if receipt.OperationID == "" {
		receipt.OperationID = current.OperationID
	}
	if receipt.ResourceID == "" {
		receipt.ResourceID = current.ResourceID
	}
	if _, err := tx.Exec("UPDATE dispatches SET state=?,operation_id=?,resource_id=?,updated_at=? WHERE reservation_key=?", receipt.State, receipt.OperationID, receipt.ResourceID, s.now().UTC().Format(time.RFC3339Nano), permit.key); err != nil {
		return err
	}
	return sqliteAudit(tx, "dispatch_"+receipt.State, permit.key, s.now())
}

func (s *SQLiteStore) LookupDispatch(ctx context.Context, key string) (DispatchRecord, error) {
	var result DispatchRecord
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		var err error
		result, _, err = dispatchRecord(tx, key)
		return err
	})
	return result, err
}

// ExecuteDispatch commits intent before calling the trusted backend once,
// outside the SQLite transaction. Any error, panic, cancellation or lost result
// remains charged and cannot be retried by replaying this method. The callback
// must enforce immutable host/resource placement and use verified credentials.
func (s *SQLiteStore) ExecuteDispatch(ctx context.Context, req Request, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) (DispatchRecord, error) {
	return s.executeDispatch(ctx, req, nil, nil, nil, nil, execute)
}

// ExecuteDispatchBound is a trusted offline/legacy test helper. Active runtime
// handles require ExecutePlannedDispatch; a binding alone is not an execution plan.
func (s *SQLiteStore) ExecuteDispatchBound(ctx context.Context, req Request, binding HostBinding, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) (DispatchRecord, error) {
	if !validHostBinding(binding) || binding.Sequence <= 0 || binding.Host != req.Host {
		return DispatchRecord{}, ErrHostBinding
	}
	return s.executeDispatch(ctx, req, &binding, nil, nil, nil, execute)
}

// ExecutePlannedDispatch is the physical multi-host gateway path. The exact
// immutable plan and its binding provenance are compared inside the intent
// transaction; altered caller fields never reach the external callback.
func (s *SQLiteStore) ExecutePlannedDispatch(ctx context.Context, plan ExecutionPlan, binding HostBinding, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) (DispatchRecord, error) {
	if !validHostBinding(binding) || binding.Sequence <= 0 || binding.Host != plan.Request.Host || plan.HostBindingSequence != binding.Sequence {
		return DispatchRecord{}, ErrHostBinding
	}
	return s.executeDispatch(ctx, plan.Request, &binding, &plan, nil, nil, execute)
}

func (s *SQLiteStore) executeDispatch(ctx context.Context, req Request, binding *HostBinding, plan *ExecutionPlan, prepared *preparedDispatch, stock *stockProviderOrigin, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) (DispatchRecord, error) {
	return s.executeDispatchMode(ctx, req, binding, plan, prepared, stock, execute, nil)
}

func (s *SQLiteStore) executeDispatchMode(ctx context.Context, req Request, binding *HostBinding, plan *ExecutionPlan, prepared *preparedDispatch, stock *stockProviderOrigin, execute func(context.Context, DispatchPermit) (DispatchReceipt, error), offlineHandle *StockCreateHandleRecord) (DispatchRecord, error) {
	if execute == nil {
		return DispatchRecord{}, ErrDenied
	}
	permit, err := s.claimDispatchMode(ctx, req, binding, plan, prepared, stock, offlineHandle != nil)
	if err != nil {
		return DispatchRecord{}, err
	}
	receipt, executionErr := func() (receipt DispatchReceipt, err error) {
		defer func() {
			if recover() != nil {
				err = ErrDispatchUnknown
			}
		}()
		if ctx.Err() != nil {
			return receipt, ctx.Err()
		}
		if offlineHandle != nil {
			if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
				return receipt, context.DeadlineExceeded
			}
		}
		return execute(ctx, *permit)
	}()
	if executionErr != nil {
		// A lost follow-up response must not erase a known create operation.
		// Keep only validated correlation fields; never preserve provider errors.
		receipt.State = "unknown"
		if !validOperationID(receipt.OperationID) {
			receipt.OperationID = ""
		}
		if !validDispatchIdentity(receipt.ResourceID) {
			receipt.ResourceID = ""
		}
	}
	persist, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var committed StockCreateHandleRecord
	if offlineHandle != nil && executionErr == nil && receipt.State == "confirmed" {
		// Persist the original result and handle atomically even if the
		// caller disconnected. No ordinary confirmation fallback is safe.
		committed, err = s.confirmOfflineStockDispatchWithHandle(persist, stock.Authority, *permit, receipt)
	} else {
		err = s.RecordDispatchOutcome(persist, *permit, receipt)
	}
	if err != nil {
		// The original intent remains durable/charged, even if saving outcome fails.
		return DispatchRecord{}, ErrDispatchUnknown
	}
	if executionErr != nil || receipt.State == "unknown" {
		return DispatchRecord{}, ErrDispatchUnknown
	}
	record, err := s.LookupDispatch(persist, req.Key)
	if err != nil {
		return DispatchRecord{}, ErrDispatchUnknown
	}
	if offlineHandle != nil {
		persistDeadline, _ := persist.Deadline()
		if persist.Err() != nil || !time.Now().Before(persistDeadline) || ctx.Err() != nil || committed.Handle.String() == "" ||
			record.State != "confirmed" || record.OperationID != receipt.OperationID || record.ResourceID != committed.ResourceID {
			return DispatchRecord{}, ErrDispatchUnknown
		}
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return DispatchRecord{}, ErrDispatchUnknown
		}
		*offlineHandle = committed
	}
	return record, nil
}
