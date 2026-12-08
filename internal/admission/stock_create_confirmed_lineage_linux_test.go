//go:build linux

package admission

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestStockCreateCommittedLineageRejectsAmbiguousConfirmation(t *testing.T) {
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, nil, nativeJobRetirementFollowUp{
		dispatchOriginalOnly: func(t *testing.T, s *SQLiteStore, plan ExecutionPlan, host HostBinding,
			authority StockProviderAuthority, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) {
			ctx := t.Context()
			if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
				t.Fatal(err)
			}
			committed, err := s.ExecuteOfflineProtectedStockDispatch(ctx, plan, host, authority, stockDigest(), execute)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.LookupStockIdentityReceipt(ctx, authority, committed.Handle); err != nil {
				t.Fatal("original confirmation failed before drift", err)
			}
			if got, err := s.RecoverOfflineProtectedStockCreate(ctx, plan, host, authority, stockDigest()); err != nil || got != committed {
				t.Fatal("exact original recovery failed before drift", err)
			}
			if got, _, err := s.ClassifyOfflineProtectedStockCreate(ctx, plan.Request.Key, authority, stockDigest()); err != nil || got != OfflineStockCreateCommitted {
				t.Fatal("exact original classification failed before drift", got, err)
			}
			// A malformed second marker is still a conflict, even though it
			// would not satisfy a timestamp-filtered count.
			if _, err := s.db.Exec("INSERT INTO audit(kind,request_key,recorded_at) VALUES(?,?,?)",
				offlineStockConfirmationAudit, committed.PermitID, committed.RecordedAt.Add(time.Second).Format(time.RFC3339Nano)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.LookupStockIdentityReceipt(ctx, authority, committed.Handle); !errors.Is(err, ErrStockIdentityReceipt) {
				t.Fatal("identity lookup accepted ambiguous confirmation", err)
			}
			if got, err := s.RecoverOfflineProtectedStockCreate(ctx, plan, host, authority, stockDigest()); !errors.Is(err, ErrStockCreateHandle) || got.Handle.String() != "" {
				t.Fatal("recovery accepted ambiguous confirmation", got, err)
			}
			if got, record, err := s.ClassifyOfflineProtectedStockCreate(ctx, plan.Request.Key, authority, stockDigest()); err != nil || got != OfflineStockCreateConflicting || record.Handle.String() != "" {
				t.Fatal("classification accepted ambiguous confirmation", got, record, err)
			}
			if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
				t.Fatal("ambiguous confirmation changed capacity")
			}
		},
	})
}
