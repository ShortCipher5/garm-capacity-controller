//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestStockAdmissionCheckpointUsesExactChargedOriginalReadOnly(t *testing.T) {
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, func(t *testing.T, s *SQLiteStore, authority StockProviderAuthority, permit DispatchPermit) {
		ctx := context.Background()
		var rawLineage, role string
		if err := s.db.QueryRow("SELECT lineage_id,runtime_kind FROM ledger_lineage WHERE id=1").Scan(&rawLineage, &role); err != nil || role != "offline" {
			t.Fatal("fixture is not the original disposable ledger", err)
		}
		scope := stockAdmissionCheckpointScope{
			LineageFingerprint: stockAdmissionCheckpointLineage(rawLineage),
			Role:               "offline", Authority: authority, PermitID: permit.ID(), RequestKey: permit.ReservationKey(),
		}
		requireRefusal := func(c context.Context, store *SQLiteStore, wrong stockAdmissionCheckpointScope) {
			t.Helper()
			if got, err := readStockAdmissionCheckpoint(c, store, wrong); got != ([32]byte{}) || !errors.Is(err, errStockAdmissionCheckpoint) {
				t.Fatal("unqualified source returned a checkpoint", err)
			}
		}
		type accounting struct {
			Ready                                     bool
			Epoch, Audits, Handles, Charges, Releases int64
		}
		state := func() accounting {
			t.Helper()
			var out accounting
			err := s.db.QueryRow(`SELECT ready,epoch,
(SELECT COUNT(*) FROM audit),
(SELECT COUNT(*) FROM offline_stock_create_handles),
(SELECT COUNT(*) FROM reservations WHERE request_key=?),
(SELECT COUNT(*) FROM releases WHERE request_key=?)
FROM metadata WHERE id=1`, scope.RequestKey, scope.RequestKey).
				Scan(&out.Ready, &out.Epoch, &out.Audits, &out.Handles, &out.Charges, &out.Releases)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		before := state()
		if before.Charges != 1 || before.Handles != 0 || before.Releases != 0 {
			t.Fatal("fixture does not represent the original retained charge")
		}
		first, err := readStockAdmissionCheckpoint(ctx, s, scope)
		if err != nil || first == ([32]byte{}) {
			t.Fatal("original stock history did not yield a scoped checkpoint", err)
		}
		// A read must not try to acquire the ledger writer reservation.
		err = s.transaction(ctx, func(_ *sql.Tx) error {
			second, readErr := readStockAdmissionCheckpoint(ctx, s, scope)
			if readErr != nil || second != first {
				t.Fatal("coherent read blocked behind a writer or changed", readErr)
			}
			return nil
		})
		if err != nil || state() != before {
			t.Fatal("read changed readiness, audit, handles, or charge", err)
		}
		reopened, err := OpenSQLite(s.path, Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		if again, err := readStockAdmissionCheckpoint(ctx, reopened, scope); err != nil || again != first {
			t.Fatal("same committed offline history lost its projection after reopen", err)
		}

		for _, change := range []struct {
			name string
			edit func(*stockAdmissionCheckpointScope)
		}{
			{"wrong role", func(x *stockAdmissionCheckpointScope) { x.Role = "active" }},
			{"wrong lineage", func(x *stockAdmissionCheckpointScope) { x.LineageFingerprint = strings.Repeat("a", 64) }},
			{"wrong original", func(x *stockAdmissionCheckpointScope) { x.PermitID = strings.Repeat("a", 32) }},
			{"wrong request", func(x *stockAdmissionCheckpointScope) { x.RequestKey = strings.Repeat("a", 64) }},
			{"wrong stock side", func(x *stockAdmissionCheckpointScope) { x.Authority.ClientFingerprint = strings.Repeat("a", 64) }},
		} {
			t.Run(change.name, func(t *testing.T) {
				bad := scope
				change.edit(&bad)
				requireRefusal(ctx, s, bad)
			})
		}
		expired, cancel := context.WithCancel(ctx)
		cancel()
		requireRefusal(expired, s, scope)

		if err := s.RecordState(ctx, scope.RequestKey, "running"); err != nil {
			t.Fatal(err)
		}
		changed, err := readStockAdmissionCheckpoint(ctx, s, scope)
		if err != nil || changed == ([32]byte{}) || changed == first {
			t.Fatal("distinct real retained-charge state did not change the commitment", err)
		}
		if err := s.RecordState(ctx, scope.RequestKey, "deleting"); err != nil {
			t.Fatal(err)
		}
		requireRefusal(ctx, s, scope)
		if err := s.RecordState(ctx, scope.RequestKey, "creating"); err != nil {
			t.Fatal(err)
		}
		archivePath := filepath.Join(sqliteBackupDir(t), "original-projection-archive.db")
		if err := s.BackupSQLite(ctx, archivePath); err != nil {
			t.Fatal(err)
		}
		archive, err := OpenSQLite(archivePath, Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer archive.Close()
		requireRefusal(ctx, archive, scope)
		// Retain the actual durable audit marker emitted by MarkDeleting. The
		// fixture does not populate its independent inventory prerequisite.
		if err := s.transaction(ctx, func(tx *sql.Tx) error {
			return sqliteAudit(tx, "deleting_marked", scope.RequestKey, s.now())
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordState(ctx, scope.RequestKey, "running"); err != nil {
			t.Fatal(err)
		}
		requireRefusal(ctx, s, scope)
	})
}
