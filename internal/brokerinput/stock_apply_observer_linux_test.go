package brokerinput

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestStockObserverColdOpenDuringRecoveryHoldsUnacknowledgedOperation(t *testing.T) {
	enableStockApplyFixtureInterface(t)
	controller, _, path, lineage := stockApplyTestController(t)
	ctx := context.Background()
	plan, now := validatedStockApplyPlan(t, 1)
	if err := controller.RecordProposal(ctx, plan, 2, now); err != nil {
		t.Fatal(err)
	}
	if err := controller.MarkDispatched(ctx, plan.Scope, stockApplyFixtureClaim(), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	id := viewOperationID(t, controller, plan.Scope)
	if err := controller.Close(); err != nil {
		t.Fatal(err)
	}
	// No reader survives the restart. A different process now owns the
	// recovery write lock while the original upstream reply is still missing.
	writer := openRawStockApplyWriter(t, path, "250")
	tx, err := writer.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	owner := hex.EncodeToString(stockApplyTestIdentity[:])
	reader, err := OpenStockApplyObserver(ctx, path, lineage, owner)
	if err != nil {
		t.Fatal("cold start needed the recovery writer lock:", err)
	}
	rec, err := reader.RecoverScope(ctx, plan.Scope, now)
	if err != nil || rec.Inflight != StockApplyInflightOutcomeUnresolved || rec.Operation == nil || rec.Operation.OperationID != id || rec.Operation.Charged != 2 || rec.Withdrawable {
		t.Fatalf("restart lost original operation/charge: %+v %v", rec, err)
	}
	if err := reader.AdmitScopeWork(ctx, plan.Scope, now); err == nil {
		t.Fatal("unacknowledged operation admitted new work")
	}
	foreign := strings.Repeat("f", 64)
	if _, err := OpenStockApplyObserver(ctx, path, lineage, foreign); !errors.Is(err, ErrStockApplyJournal) {
		t.Fatal("accepted foreign owner:", err)
	}
	if _, err := tx.Exec("UPDATE stock_apply_binding SET identity=? WHERE id=1", foreign); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.RecoverScope(ctx, plan.Scope, now); err != nil {
		t.Fatal("observer read uncommitted owner change:", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.RecoverScope(ctx, plan.Scope, now); !errors.Is(err, ErrStockApplyJournal) {
		t.Fatal("observer followed changed binding:", err)
	}
}
