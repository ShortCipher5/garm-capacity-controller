//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// preparedOfflineStockDispatch is checked in the same transaction that would
// claim dispatch, before the callback can submit anything. A runtime,
// restored/archive or partially prepared ledger is not a qualification ledger.
// It does not create or migrate storage. Every journal object must match its
// exact expected definition; automatic indexes for the exact table constraints
// have NULL SQL, and any additional user-defined object changes the catalog.
func stockHandleCatalogExact(tx *sql.Tx) bool {
	expected := map[string]int{}
	for _, object := range sqliteOfflineStockJournalObjects {
		expected[object.table]++
		var got string
		if err := tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE type=? AND name=? AND tbl_name=?", object.kind, object.name, object.table).Scan(&got); err != nil || got != object.sql {
			return false
		}
	}
	for table, want := range expected {
		var objects int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM main.sqlite_schema
WHERE tbl_name=? AND (type!='index' OR sql IS NOT NULL)`, table).Scan(&objects); err != nil || objects != want {
			return false
		}
	}
	return true
}

func preparedOfflineStockDispatch(tx *sql.Tx) bool {
	if requireOfflineBroker(tx) != nil {
		return false
	}
	return stockHandleCatalogExact(tx)
}

// ExecuteOfflineProtectedStockDispatch connects the original one-shot stock
// dispatch and protected callback to its atomic offline confirmation. The
// caller must have explicitly prepared the offline handle journal. The returned
// record is the only original-identity handoff: it exists solely after the
// binding committed, and a lost acknowledgment must be served by
// RecoverOfflineProtectedStockCreate, never by a second dispatch.
func (s *SQLiteStore) ExecuteOfflineProtectedStockDispatch(ctx context.Context, plan ExecutionPlan, binding HostBinding, authority StockProviderAuthority, commandDigest string, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) (StockCreateHandleRecord, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.RuntimeLineageBound() {
		return StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	origin := stockProviderOrigin{Authority: authority, CommandDigest: commandDigest}
	if !validStockOrigin(origin, PlacementRequest{Execution: plan.Execution, Pool: plan.Request.Pool}) {
		return StockCreateHandleRecord{}, ErrStockProviderOrigin
	}
	if !validHostBinding(binding) || binding.Sequence <= 0 || binding.Host != plan.Request.Host || plan.HostBindingSequence != binding.Sequence {
		return StockCreateHandleRecord{}, ErrHostBinding
	}
	var handle StockCreateHandleRecord
	if _, err := s.executeDispatchMode(ctx, plan.Request, &binding, &plan, nil, &origin, execute, &handle); err != nil {
		return StockCreateHandleRecord{}, err
	}
	return handle, nil
}

// RecoverOfflineProtectedStockCreate answers a repeated identical stock CREATE
// after a lost acknowledgment or restart. It physically reads only the durable
// protected records: the exact admitted plan, the original stock origin, the
// confirmed original dispatch and the committed handle binding. It never runs
// the callback, never charges or releases, and never reconstructs identity from
// a runner name, labels or a current provider listing. A missing, ambiguous or
// conflicting binding keeps the reservation charged and returns no handle.
func (s *SQLiteStore) RecoverOfflineProtectedStockCreate(ctx context.Context, plan ExecutionPlan, binding HostBinding, authority StockProviderAuthority, commandDigest string) (StockCreateHandleRecord, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.RuntimeLineageBound() {
		return StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	origin := stockProviderOrigin{Authority: authority, CommandDigest: commandDigest}
	if !validStockOrigin(origin, PlacementRequest{Execution: plan.Execution, Pool: plan.Request.Pool}) {
		return StockCreateHandleRecord{}, ErrStockProviderOrigin
	}
	if !validHostBinding(binding) || binding.Sequence <= 0 || binding.Host != plan.Request.Host || plan.HostBindingSequence != binding.Sequence {
		return StockCreateHandleRecord{}, ErrHostBinding
	}
	var out StockCreateHandleRecord
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		stored, err := executionPlanRecord(tx, plan.Request.Key)
		if err != nil {
			return ErrStockCreateHandle
		}
		a, errA := json.Marshal(stored)
		b, errB := json.Marshal(plan)
		if errA != nil || errB != nil || string(a) != string(b) {
			return ErrStockCreateHandle
		}
		if err := checkStockProviderOrigin(tx, stored, &origin); err != nil {
			return ErrStockCreateHandle
		}
		dispatch, permit, err := dispatchRecord(tx, plan.Request.Key)
		if err != nil || dispatch.State != "confirmed" || dispatch.OriginalPreparationSequence != 0 ||
			dispatch.StockProviderSequence <= 0 || dispatch.HostBindingSequence != binding.Sequence {
			return ErrStockCreateHandle
		}
		if err := s.recordOfflineStockCreateHandleTx(tx, authority, DispatchPermit{key: plan.Request.Key, id: permit}, true, &out); err != nil {
			return err
		}
		_, _, err = confirmedOfflineStockCreateLineage(tx, authority, out.Handle)
		if err != nil {
			return ErrStockCreateHandle
		}
		return nil
	})
	if err != nil {
		return StockCreateHandleRecord{}, err
	}
	if deadline, ok := ctx.Deadline(); ctx.Err() != nil || (ok && !time.Now().Before(deadline)) {
		return StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	return out, nil
}

// OfflineStockCreateAttempt classifies the durable claim state of one exact
// stock CREATE command. It decides whether a first CREATE may proceed at all;
// it is never permission to repeat a physical create.
type OfflineStockCreateAttempt uint8

const (
	// OfflineStockCreateAbsent means no durable claim exists for the command:
	// a legitimate first CREATE may proceed through the ordinary one-shot path.
	OfflineStockCreateAbsent OfflineStockCreateAttempt = iota
	// OfflineStockCreateCommitted means the original CREATE confirmed and its
	// original-identity binding committed. The exact handle stays retrievable
	// through RecoverOfflineProtectedStockCreate; a committed history is not
	// proof the runner is still alive and never authorizes another CREATE.
	OfflineStockCreateCommitted
	// OfflineStockCreateUnresolved means a claim exists but never confirmed:
	// charged, never re-dispatched, no usable result.
	OfflineStockCreateUnresolved
	// OfflineStockCreateConflicting means durable facts drifted or contradict
	// the command: charged, no usable result, no fallback.
	OfflineStockCreateConflicting
)

// ClassifyOfflineProtectedStockCreate physically reads only the durable ledger
// to distinguish a first attempt from a committed, unresolved or conflicting
// replay. A first attempt requires the exact private v2 catalog in the same
// read snapshot, not a readiness check from facade construction. It never
// fetches metadata, dispatches, writes or reconstructs identity from a name.
func (s *SQLiteStore) ClassifyOfflineProtectedStockCreate(ctx context.Context, key string, authority StockProviderAuthority, commandDigest string) (OfflineStockCreateAttempt, StockCreateHandleRecord, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.RuntimeLineageBound() {
		return OfflineStockCreateConflicting, StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return OfflineStockCreateConflicting, StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	if !bindingFingerprint(key) || !bindingFingerprint(commandDigest) {
		return OfflineStockCreateConflicting, StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	origin := stockProviderOrigin{Authority: authority, CommandDigest: commandDigest}
	attempt := OfflineStockCreateConflicting
	var record StockCreateHandleRecord
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !preparedOfflineStockDispatch(tx) {
			return ErrStockCreateHandle
		}
		// A cancellation can outlive all associated active rows.
		var cancelled bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE request_key=?)", key).Scan(&cancelled) != nil {
			return ErrStockCreateHandle
		}
		if cancelled {
			return nil
		}
		plan, err := executionPlanRecord(tx, key)
		if errors.Is(err, sql.ErrNoRows) {
			// A reservation, dispatch or origin without its plan is legacy or
			// drifted history, never a first attempt.
			var extra bool
			if tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM reservations WHERE request_key=?)
OR EXISTS(SELECT 1 FROM dispatches WHERE reservation_key=?)
OR EXISTS(SELECT 1 FROM stock_provider_origins WHERE request_key=?)`, key, key, key).Scan(&extra) != nil {
				return ErrStockCreateHandle
			}
			if !extra {
				attempt = OfflineStockCreateAbsent
			}
			return nil
		}
		if err != nil {
			return nil
		}
		if checkStockProviderOrigin(tx, plan, &origin) != nil {
			return nil
		}
		dispatch, permit, err := dispatchRecord(tx, key)
		if errors.Is(err, sql.ErrNoRows) {
			// Charged but never claimed: the one-shot claim is still the only
			// path that may decide whether a first dispatch can run.
			attempt = OfflineStockCreateAbsent
			return nil
		}
		if err != nil {
			return nil
		}
		switch dispatch.State {
		case "confirmed":
			if dispatch.OriginalPreparationSequence != 0 || dispatch.StockProviderSequence <= 0 {
				return nil
			}
			var committed StockCreateHandleRecord
			if err := s.recordOfflineStockCreateHandleTx(tx, authority, DispatchPermit{key: key, id: permit}, true, &committed); err != nil {
				return nil
			}
			if _, _, err := confirmedOfflineStockCreateLineage(tx, authority, committed.Handle); err != nil {
				return nil
			}
			attempt, record = OfflineStockCreateCommitted, committed
		case "intent", "submitted", "unknown":
			attempt = OfflineStockCreateUnresolved
		}
		return nil
	})
	if err != nil {
		return OfflineStockCreateConflicting, StockCreateHandleRecord{}, err
	}
	if deadline, ok := ctx.Deadline(); ctx.Err() != nil || (ok && !time.Now().Before(deadline)) {
		return OfflineStockCreateConflicting, StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	return attempt, record, nil
}
