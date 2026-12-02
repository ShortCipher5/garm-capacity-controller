//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

func TestOfflineStockDeleteHistoryKeepsOriginalReservationAfterRestart(t *testing.T) {
	for _, tc := range []struct {
		name, outcome           string
		withoutDeleteAcceptance bool
	}{
		{"unknown", "unknown", false},
		{"unknown without acceptance", "unknown", true},
		{"failed", "failed", false},
		{"succeeded", "succeeded", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var issued StockCreateHandleRecord
			nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t,
				func(t *testing.T, s *SQLiteStore, authority StockProviderAuthority, permit DispatchPermit) {
					var err error
					issued, err = s.RecordStockCreateHandle(t.Context(), authority, permit)
					if err != nil {
						t.Fatal(err)
					}
					assertNoOfflineStockDeleteHistory(t, s, t.Context(), authority, issued.Handle)
				}, nativeJobRetirementFollowUp{
					outcome:                 tc.outcome,
					withoutDeleteAcceptance: tc.withoutDeleteAcceptance,
					afterReopen: func(t *testing.T, s *SQLiteStore) {
						ctx, authority := t.Context(), issued.Authority
						before, err := s.ReadSnapshot(ctx)
						if err != nil {
							t.Fatal(err)
						}
						v, err := s.LookupOfflineStockDeleteHistory(ctx, authority, issued.Handle)
						if err != nil || v.TerminalOutcome != tc.outcome || v.OutcomeObservedAt.IsZero() ||
							v.RetainedReservation != before.Reservations[issued.RequestKey].Request.Resources ||
							v.RetainedReservation.Runners != 1 || before.Allocated.Global.Runners != 1 {
							t.Fatalf("lost exact recorded outcome/charge after reopen: %+v %v", v, err)
						}
						bad := authority
						bad.ProviderName += "-unbound"
						assertNoOfflineStockDeleteHistory(t, s, ctx, bad, issued.Handle)
						unknownHandle, err := stockhandle.New()
						if err != nil {
							t.Fatal(err)
						}
						assertNoOfflineStockDeleteHistory(t, s, ctx, authority, unknownHandle)
						canceled, cancel := context.WithCancel(ctx)
						cancel()
						assertNoOfflineStockDeleteHistory(t, s, canceled, authority, issued.Handle)
						after, err := s.ReadSnapshot(ctx)
						if err != nil || len(before.Audit) == 0 || len(before.Audit) != len(after.Audit) || before.Audit[0] != after.Audit[0] ||
							before.Reservations[issued.RequestKey] != after.Reservations[issued.RequestKey] ||
							before.Allocated.Global != after.Allocated.Global {
							t.Fatalf("offline diagnostic changed the ledger: %v", err)
						}

						if tc.withoutDeleteAcceptance {
							claim, err := s.LookupNativeRetirementClaim(ctx, issued.PermitID, NativeRetireDelete)
							if err != nil {
								t.Fatal(err)
							}
							// Deliberately incomplete synthetic stored history: the
							// journal asserts acceptance, without its exact receipt.
							if err := s.transaction(ctx, func(tx *sql.Tx) error {
								return sqliteAudit(tx, "native_retirement_recorded", claim.ID+":accepted", s.now())
							}); err != nil {
								t.Fatal(err)
							}
							assertNoOfflineStockDeleteHistory(t, s, ctx, authority, issued.Handle)
							if snap, err := s.ReadSnapshot(ctx); err != nil ||
								snap.Reservations[issued.RequestKey] != after.Reservations[issued.RequestKey] ||
								snap.Allocated.Global != after.Allocated.Global {
								t.Fatal("incomplete audit refusal did not retain original charge", err)
							}
							return
						}
						if tc.outcome != "unknown" {
							return
						}
						backup, archivePath := filepath.Join(sqliteBackupDir(t), "source.db"), filepath.Join(sqliteBackupDir(t), "archive.db")
						if err := s.BackupSQLite(ctx, backup); err != nil {
							t.Fatal(err)
						}
						if err := RestoreSQLite(ctx, backup, archivePath); err != nil {
							t.Fatal(err)
						}
						archive, err := OpenSQLite(archivePath, Config{})
						if err != nil {
							t.Fatal(err)
						}
						defer archive.Close()
						assertNoOfflineStockDeleteHistory(t, archive, ctx, authority, issued.Handle)
						if snapshot, err := archive.ReadSnapshot(ctx); err != nil || snapshot.Allocated.Global.Runners != 1 {
							t.Fatalf("archive refusal lost accounting: %v", err)
						}
					},
				})
		})
	}
}

func assertNoOfflineStockDeleteHistory(t *testing.T, s *SQLiteStore, ctx context.Context, authority StockProviderAuthority, handle stockhandle.Handle) {
	t.Helper()
	v, err := s.LookupOfflineStockDeleteHistory(ctx, authority, handle)
	if !errors.Is(err, ErrStockDeleteHistory) || v != (OfflineStockDeleteHistory{}) {
		t.Fatalf("unqualified input produced history: %+v %v", v, err)
	}
}
