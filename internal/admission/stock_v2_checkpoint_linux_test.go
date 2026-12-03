//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
)

func TestOfflineStockV2CheckpointRequiresExactChargedOriginal(t *testing.T) {
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, nil, nativeJobRetirementFollowUp{
		dispatchOriginalOnly: func(t *testing.T, s *SQLiteStore, plan ExecutionPlan, host HostBinding,
			authority StockProviderAuthority, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) {
			ctx := t.Context()
			if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
				t.Fatal(err)
			}
			original, err := s.ExecuteOfflineProtectedStockDispatch(ctx, plan, host, authority, stockDigest(), execute)
			if err != nil {
				t.Fatal(err)
			}
			var lineage string
			if err := s.db.QueryRow("SELECT lineage_id FROM ledger_lineage WHERE id=1").Scan(&lineage); err != nil {
				t.Fatal(err)
			}
			scope := OfflineStockV2CheckpointScope{
				LineageFingerprint: stockAdmissionCheckpointLineage(lineage),
				Authority:          authority,
				PermitID:           original.PermitID,
				RequestKey:         original.RequestKey,
				Host:               host,
				Handle:             original.Handle,
			}
			if s.runtimeFile == nil {
				t.Fatal("fixture lacks held ledger")
			}
			initial, err := s.ReadOfflineStockV2Checkpoint(ctx, scope)
			if err != nil || initial == ([32]byte{}) {
				t.Fatal("exact original did not produce a checkpoint", err)
			}
			if err := s.transaction(ctx, func(_ *sql.Tx) error {
				if got, err := s.ReadOfflineStockV2Checkpoint(ctx, scope); err != nil || got != initial {
					t.Fatal("checkpoint needed writer or changed projection", err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			refused := func(pin OfflineStockV2CheckpointScope) {
				t.Helper()
				if got, err := s.ReadOfflineStockV2Checkpoint(ctx, pin); !errors.Is(err, errStockAdmissionCheckpoint) || got != ([32]byte{}) {
					t.Fatal("unqualified checkpoint succeeded", err)
				}
			}
			wrong := scope
			wrong.Host.ServerKeyFingerprint = strings.Repeat("a", 64)
			refused(wrong)
			wrong = scope
			wrong.LineageFingerprint = strings.Repeat("c", 64)
			refused(wrong)
			// Keep the original charge; a durable deletion marker cannot
			// serve as a reconnectable no-intent checkpoint.
			if err := s.transaction(ctx, func(tx *sql.Tx) error {
				return sqliteAudit(tx, "deleting_marked", original.RequestKey, s.now())
			}); err != nil {
				t.Fatal(err)
			}
			refused(scope)
			if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
				t.Fatal("checkpoint changed the retained charge")
			}
		},
	})
}
