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
			// The authenticated current evidence fixture supplies the generation
			// independently of the durable CREATE result returned by the fence.
			current := func(ctx context.Context, a StockProviderAuthority, h stockhandle.Handle) (StockDeleteCurrentObservation, error) {
				if a != authority || h != created.Handle {
					t.Fatal("fence passed a different scope or handle to the current reader")
				}
				return StockDeleteCurrentObservation{Subject: StockDeleteReadSubject{
					Authority: created.Authority, PermitID: created.PermitID, RequestKey: created.RequestKey,
					Host: created.Host, HostBindingSequence: created.HostBindingSequence, DomainID: created.DomainID,
					NativeName: created.NativeName, ResourceID: created.ResourceID,
					Generation:        nativeGeneration,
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
			if original.Generation != nativeGeneration || !validStockDeleteReadSubject(original) {
				t.Fatal("fence did not bind the confirmed incarnation generation")
			}
			if err := CheckStockDeleteHandle(ctx, authority, created.Handle.String(), s.StockDeleteBindingRead(current)); err != nil {
				t.Fatal("exact current and confirmed generations did not join", err)
			}
			replacement := func(ctx context.Context, a StockProviderAuthority, h stockhandle.Handle) (StockDeleteCurrentObservation, error) {
				got, err := current(ctx, a, h)
				got.Subject.Generation = "12345678-0000-4000-8000-000000000009"
				return got, err
			}
			if err := CheckStockDeleteHandle(ctx, authority, created.Handle.String(), s.StockDeleteBindingRead(replacement)); !errors.Is(err, ErrStockDeleteIdentity) {
				t.Fatal("different current generation passed", err)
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
			// Even an exact incarnation must not pass with a ledger hold.
			if err := CheckStockDeleteHandle(ctx, authority, created.Handle.String(), s.StockDeleteBindingRead(current)); !errors.Is(err, ErrStockDeleteIdentity) {
				t.Fatal("DELETE identity passed during the hold", err)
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
