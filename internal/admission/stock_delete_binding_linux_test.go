//go:build linux

package admission

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// The fenced binding read joins the durable original, the ledger hold/cancel
// state and current evidence under one admitted read fence. It identifies the
// original runner only: it never enables live DELETE, never releases the slot
// and never treats the retained accounting record as proof that the instance
// or its storage is gone.
func TestStockDeleteBindingReadJoinsOriginalUnderOneFence(t *testing.T) {
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, nil, nativeJobRetirementFollowUp{
		dispatchOriginalOnly: func(t *testing.T, s *SQLiteStore, plan ExecutionPlan, host HostBinding,
			authority StockProviderAuthority, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) {
			ctx := context.Background()
			if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
				t.Fatal(err)
			}
			created, err := s.ExecuteOfflineProtectedStockDispatch(ctx, plan, host, authority, stockDigest(), execute)
			if err != nil || created.Handle.String() == "" {
				t.Fatalf("fixture did not commit the original binding: %v", err)
			}
			var maxAudit int64
			if err := s.db.QueryRow("SELECT COALESCE(MAX(sequence),0) FROM audit").Scan(&maxAudit); err != nil {
				t.Fatal(err)
			}
			// The current evidence fixture reports the exact original
			// incarnation plus a generation marker the durable side does not
			// yet retain. It is never copied from the durable record by the
			// adapter; the reader owns it.
			current := func(ctx context.Context, a StockProviderAuthority, h stockhandle.Handle) (StockDeleteCurrentObservation, error) {
				if a != authority || h != created.Handle {
					t.Fatal("fence passed a different scope or handle to the current reader")
				}
				return StockDeleteCurrentObservation{Subject: StockDeleteReadSubject{
					Authority: created.Authority, PermitID: created.PermitID, RequestKey: created.RequestKey,
					Host: created.Host, HostBindingSequence: created.HostBindingSequence, DomainID: created.DomainID,
					NativeName: created.NativeName, ResourceID: created.ResourceID,
					Generation:        "12345678-0000-4000-8000-000000000009",
					CreateOperationID: created.CreateOperationID, StartOperationID: created.StartOperationID,
					StockInstanceID: created.StockInstanceID, StockSourceIdentity: created.StockSourceIdentity,
				}, ObservedAt: time.Now()}, nil
			}
			observation, err := s.StockDeleteBindingRead(current)(ctx, authority, created.Handle)
			if err != nil {
				t.Fatal(err)
			}
			original := observation.DurableOriginal
			if observation.Handle != created.Handle || original.Authority != authority || original.PermitID != created.PermitID ||
				original.RequestKey != plan.Request.Key || original.ResourceID != nativeResource ||
				original.StockInstanceID != "33333333-3333-4333-8333-333333333333" || original.NativeName != plan.Execution.Name ||
				original.CreateOperationID != nativeCreateOp || original.StartOperationID != nativeStartOp {
				t.Fatalf("fence did not derive the committed original: %+v", observation)
			}
			if original.Generation != "" || validStockDeleteReadSubject(original) {
				t.Fatal("fence populated a generation the binding does not retain")
			}
			if observation.Disposition != StockDeleteReadClear {
				t.Fatal("unheld original reported a hold", observation.Disposition)
			}
			if observation.Current.ResourceID != created.ResourceID || observation.ObservedAt.IsZero() {
				t.Fatal("current evidence was not joined inside the fence", observation.Current)
			}
			// The ledger's hold state is derived under the same fence, never
			// accepted from the current reader.
			if _, err := s.db.Exec("INSERT INTO audit(kind,request_key,recorded_at) VALUES('deleting_marked',?,?)",
				plan.Request.Key, s.now().UTC().Format(time.RFC3339Nano)); err != nil {
				t.Fatal(err)
			}
			held, err := s.StockDeleteBindingRead(current)(ctx, authority, created.Handle)
			if err != nil || held.Disposition != StockDeleteReadHeld {
				t.Fatal("deleting marker did not hold under the fence", held.Disposition, err)
			}
			// Reader failure, a missing reader, a foreign scope and an unknown
			// handle all refuse neutrally.
			failing := func(context.Context, StockProviderAuthority, stockhandle.Handle) (StockDeleteCurrentObservation, error) {
				return StockDeleteCurrentObservation{}, errors.New("current evidence unavailable")
			}
			if _, err := s.StockDeleteBindingRead(failing)(ctx, authority, created.Handle); err == nil {
				t.Fatal("current reader failure escaped the fence")
			}
			if _, err := s.StockDeleteBindingRead(nil)(ctx, authority, created.Handle); !errors.Is(err, ErrStockDeleteIdentity) {
				t.Fatal("missing current reader accepted")
			}
			foreign := authority
			foreign.ClientFingerprint = "0000000000000000000000000000000000000000000000000000000000000000"
			if _, err := s.StockDeleteBindingRead(current)(ctx, foreign, created.Handle); err == nil {
				t.Fatal("foreign scope read the original")
			}
			unknown, err := stockhandle.New()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.StockDeleteBindingRead(current)(ctx, authority, unknown); err == nil {
				t.Fatal("unknown handle read the original")
			}
			// End to end the check still holds: the durable side retains no
			// independently authenticated incarnation generation, so this is
			// missing evidence, not a proven mismatch. The replacement, stale
			// scope and cancellation negatives with complete subjects are
			// proven by TestScopedStockDeleteReadRejectsUnknownForeignOrReusedIdentity.
			if err := CheckStockDeleteHandle(ctx, authority, created.Handle.String(), s.StockDeleteBindingRead(current)); !errors.Is(err, ErrStockDeleteIdentity) {
				t.Fatal("DELETE identity passed without a retained incarnation marker", err)
			}
			// Apart from the explicit deleting marker above, the fence wrote
			// nothing: no release, no DELETE, charge and binding retained.
			var releases int
			if err := s.db.QueryRow("SELECT COUNT(*) FROM releases WHERE request_key=?", plan.Request.Key).Scan(&releases); err != nil || releases != 0 {
				t.Fatal("identity read released the slot", err)
			}
			var markers int
			if err := s.db.QueryRow("SELECT COUNT(*) FROM audit WHERE sequence>? AND kind!='deleting_marked'", maxAudit).Scan(&markers); err != nil || markers != 0 {
				t.Fatal("fence mutated the ledger", err)
			}
			retained, err := s.LookupStockCreateHandle(ctx, authority, created.Handle)
			if err != nil || retained != created {
				t.Fatal("identity read consumed the original binding", err)
			}
			if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
				t.Fatal("identity read changed the retained charge")
			}
		},
	})
}
