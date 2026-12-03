//go:build linux

package admission

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// The binding-derived DELETE identity join identifies the original runner only.
// It never enables live DELETE, never releases the slot and never treats the
// retained accounting record as proof that the instance or its storage is gone.
func TestStockDeleteBindingReadJoinsOriginalButNeverAuthorizes(t *testing.T) {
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
			original, err := s.LookupStockDeleteOriginal(ctx, authority, created.Handle)
			if err != nil {
				t.Fatal(err)
			}
			if original.ResourceID != nativeResource || original.StockInstanceID != "33333333-3333-4333-8333-333333333333" ||
				original.NativeName != plan.Execution.Name || original.PermitID == "" {
				t.Fatalf("durable original is not the committed binding: %+v", original)
			}
			if validStockDeleteReadSubject(original) {
				t.Fatal("binding without an independent incarnation marker masqueraded as a complete DELETE subject")
			}
			current := func(ctx context.Context, a StockProviderAuthority, h stockhandle.Handle) (StockDeleteCurrentObservation, error) {
				subject := original
				subject.Generation = "12345678-0000-4000-8000-000000000009"
				return StockDeleteCurrentObservation{Subject: subject, Disposition: StockDeleteReadClear, ObservedAt: time.Now()}, nil
			}
			// Even a fully matching current observation holds: the durable
			// binding does not yet retain the independent incarnation marker,
			// so the identity is missing evidence, never a match.
			if err := CheckStockDeleteHandle(ctx, authority, created.Handle.String(), s.StockDeleteBindingRead(current)); !errors.Is(err, ErrStockDeleteIdentity) {
				t.Fatal("DELETE identity passed without a retained incarnation marker", err)
			}
			// A same-name replacement in current evidence is never the original.
			replacement := func(ctx context.Context, a StockProviderAuthority, h stockhandle.Handle) (StockDeleteCurrentObservation, error) {
				subject := original
				subject.ResourceID = "12345678-0000-4000-8000-000000000010"
				subject.Generation = "12345678-0000-4000-8000-000000000011"
				return StockDeleteCurrentObservation{Subject: subject, Disposition: StockDeleteReadClear, ObservedAt: time.Now()}, nil
			}
			if err := CheckStockDeleteHandle(ctx, authority, created.Handle.String(), s.StockDeleteBindingRead(replacement)); !errors.Is(err, ErrStockDeleteIdentity) {
				t.Fatal("same-name replacement identified as the original", err)
			}
			// Wrong scope and stale authority never reach a usable identity.
			foreign := authority
			foreign.PoolID = "other"
			if err := CheckStockDeleteHandle(ctx, foreign, created.Handle.String(), s.StockDeleteBindingRead(current)); !errors.Is(err, ErrStockDeleteIdentity) {
				t.Fatal("foreign scope identified the original", err)
			}
			stale := authority
			stale.ClientFingerprint = strings.Repeat("0", 64)
			if err := CheckStockDeleteHandle(ctx, stale, created.Handle.String(), s.StockDeleteBindingRead(current)); !errors.Is(err, ErrStockDeleteIdentity) {
				t.Fatal("stale authority identified the original", err)
			}
			// Missing current evidence, an unknown hold disposition and a
			// missing reader all hold with the charge retained.
			failing := func(context.Context, StockProviderAuthority, stockhandle.Handle) (StockDeleteCurrentObservation, error) {
				return StockDeleteCurrentObservation{}, errors.New("current evidence unavailable")
			}
			unknown := func(ctx context.Context, a StockProviderAuthority, h stockhandle.Handle) (StockDeleteCurrentObservation, error) {
				o, err := current(ctx, a, h)
				o.Disposition = StockDeleteReadUnknown
				return o, err
			}
			for name, read := range map[string]StockDeleteCurrentRead{"failing": failing, "unknown": unknown, "missing": nil} {
				if err := CheckStockDeleteHandle(ctx, authority, created.Handle.String(), s.StockDeleteBindingRead(read)); !errors.Is(err, ErrStockDeleteIdentity) {
					t.Fatal("incomplete current evidence did not hold", name, err)
				}
			}
			// The whole join is read-only: no DELETE, no release, no ledger
			// change, and the original binding remains exactly retrievable.
			var after int64
			if err := s.db.QueryRow("SELECT COALESCE(MAX(sequence),0) FROM audit").Scan(&after); err != nil || after != maxAudit {
				t.Fatalf("DELETE identity read mutated the ledger: %d -> %d, %v", maxAudit, after, err)
			}
			var releases int
			if err := s.db.QueryRow("SELECT COUNT(*) FROM releases WHERE request_key=?", plan.Request.Key).Scan(&releases); err != nil || releases != 0 {
				t.Fatal("identity read released the slot", err)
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
