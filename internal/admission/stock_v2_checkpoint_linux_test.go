//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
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
			t.Run("observations-expire-before-return", func(t *testing.T) {
				var config Config
				if err := s.readTransaction(ctx, func(tx *sql.Tx) error {
					var err error
					config, _, _, _, err = sqliteMetadata(tx)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				clock := s.now
				defer func() { s.now = clock }()
				fresh := clock()
				expired := fresh.Add(config.MaxObservationAge).Add(time.Nanosecond)
				if len(config.Hosts) == 0 || !sqliteObservationsFresh(config, fresh) || sqliteObservationsFresh(config, expired) {
					t.Fatal("freshness control does not span real configured observations")
				}
				calls := 0
				s.now = func() time.Time {
					calls++
					if calls <= 2 { // Both checks inside the real SQLite read.
						return fresh
					}
					return expired
				}
				got, err := s.ReadOfflineStockV2Checkpoint(ctx, scope)
				if !errors.Is(err, errStockAdmissionCheckpoint) || got != ([32]byte{}) || calls != 3 {
					t.Fatalf("expired snapshot returned a checkpoint: clock reads %d, error %v", calls, err)
				}
			})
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

func TestOfflineStockV2CheckpointFreshnessUsesBothClocks(t *testing.T) {
	wall := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	local := time.Now()
	store := &SQLiteStore{now: func() time.Time { return wall }}
	config := Config{
		MaxObservationAge: time.Hour,
		Hosts: map[string]Host{
			"newer": {ObservedAt: wall.Add(-time.Minute)},
			"older": {ObservedAt: wall.Add(-2 * time.Minute)},
		},
	}
	digest := [32]byte{1}
	good := sealOfflineStockV2Checkpoint(store, config, digest, local, wall)
	if good.Digest() != digest {
		t.Fatal("exact fresh snapshot did not carry its digest")
	}
	expiredLocally := sealOfflineStockV2Checkpoint(store, config, digest, local.Add(-time.Hour), wall)
	if expiredLocally.Digest() != ([32]byte{}) {
		t.Fatal("a still-fresh wall clock extended the elapsed local cutoff")
	}
	wall = wall.Add(58 * time.Minute)
	if good.Digest() != ([32]byte{}) {
		t.Fatal("the newest host extended the oldest host's cutoff")
	}
	wall = good.sampledWall.Add(-time.Nanosecond)
	if good.Digest() != ([32]byte{}) {
		t.Fatal("wall clock rollback extended freshness")
	}
}
