//go:build linux

package offlinestack

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type tier1ReleaseAuthorityFixture struct {
	ctx           context.Context
	store         *admission.SQLiteStore
	operator      *tier1writer.Client
	host          nativecontroller.Configuration
	authority     admission.StockProviderAuthority
	handle        stockhandle.Handle
	database      string
	identity      string
	nextAuthority string
}

func TestTier1ActiveWriterPhysicalReleaseAuthority(t *testing.T) {
	for _, releaseFirst := range []bool{false, true} {
		name := "fenced_before_release"
		if releaseFirst {
			name = "handover_keeps_prior_receipt"
		}
		t.Run(name, func(t *testing.T) {
			exerciseTier1ActiveWriterTurnover(t, func(f tier1ReleaseAuthorityFixture) {
				testTier1PhysicalReleaseAuthority(t, f, releaseFirst)
			})
		})
	}
}

func testTier1PhysicalReleaseAuthority(t *testing.T, f tier1ReleaseAuthorityFixture, releaseFirst bool) {
	t.Helper()
	coordinator, err := nativecontroller.NewGuarded(f.ctx, f.host)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := coordinator.ObservePhysicalRetirement(f.ctx, f.authority, f.handle)
	if err != nil || !proof.Valid() {
		t.Fatalf("expected current authenticated proof before operator action: %v", err)
	}

	var committed admission.GuardedStockReleaseResult
	wantStatus, wantCharge := "fenced", int64(1)
	if releaseFirst {
		committed, err = f.store.ReleaseGuardedOriginalStockRunner(f.ctx, f.authority, f.handle, proof, tier1Group)
		if err != nil {
			t.Fatalf("active writer did not commit qualified release: %v", err)
		}
		if _, err := f.operator.PrepareHandover(f.ctx, tier1writer.DeterministicOperationID("release-handover", "1"), 1, strings.Repeat("9", 64), f.nextAuthority); err != nil {
			t.Fatalf("could not enter handover hold after release: %v", err)
		}
		wantStatus, wantCharge = "handover_pending", 0
	} else {
		// Even an activated ledger's unpinned maintenance handle is not
		// a writer. Obtaining valid custody proof does not change that.
		unpinned, err := admission.OpenActiveTier1UnactivatedSQLite(f.ctx, f.database, f.identity)
		if err != nil {
			t.Fatal(err)
		}
		_, releaseErr := unpinned.ReleaseGuardedOriginalStockRunner(f.ctx, f.authority, f.handle, proof, tier1Group)
		if err := unpinned.Close(); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(releaseErr, admission.ErrTier1WriterAuthority) {
			t.Fatalf("unpinned handle accepted physical release: %v", releaseErr)
		}
		if _, err := f.operator.FenceAuthority(f.ctx, tier1writer.DeterministicOperationID("release-fence", "1"), 1, "fixture fence before release"); err != nil {
			t.Fatal(err)
		}
	}

	before, err := f.store.InspectActiveTier1Status(f.ctx)
	if err != nil || before.State != wantStatus || int64(before.HeldChargeCount) != wantCharge || before.GroupCharged[tier1Group] != wantCharge {
		t.Fatalf("wanted %s with %d charge, got %+v (%v)", wantStatus, wantCharge, before, err)
	}
	// The proof was obtained before the operator action. Enter the release
	// transaction directly as a request past the old handler's authority check.
	if _, err := f.store.ReleaseGuardedOriginalStockRunner(f.ctx, f.authority, f.handle, proof, tier1Group); !errors.Is(err, admission.ErrTier1NotActivated) {
		t.Fatalf("%s writer accepted release mutation: %v", wantStatus, err)
	}
	tombstone, found, err := f.store.LookupGuardedOriginalStockRelease(f.ctx, f.authority, f.handle)
	if err != nil || found != releaseFirst {
		t.Fatalf("unexpected tombstone after refused release: found=%v err=%v", found, err)
	}
	if releaseFirst && (tombstone.RequestKey != committed.RequestKey || tombstone.Release.Request != committed.Release.Request ||
		tombstone.Release.AbsenceDigest != committed.Release.AbsenceDigest || !tombstone.Release.ReleasedAt.Equal(committed.Release.ReleasedAt)) {
		t.Fatalf("existing exact tombstone changed: got %+v want %+v", tombstone, committed)
	}
	// Both an unresolved original and the verified ZFS release history must
	// survive export. Neither artifact can acquire the writer's authority.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	archive, restored := filepath.Join(dir, "archive.db"), filepath.Join(dir, "restored.db")
	if err := f.store.BackupSQLite(f.ctx, archive); err != nil {
		t.Fatal("ZFS backup", err)
	}
	if err := admission.RestoreSQLite(f.ctx, archive, restored); err != nil {
		t.Fatal("ZFS restore", err)
	}
	for _, path := range []string{archive, restored} {
		if active, err := admission.OpenActiveTier1UnactivatedSQLite(f.ctx, path, f.identity); active != nil || !errors.Is(err, admission.ErrRuntimeLineage) {
			t.Fatal("ZFS archive enabled", err)
		}
	}
	after, err := f.store.InspectActiveTier1Status(f.ctx)
	if err != nil || after.AuditSequence != before.AuditSequence || after.HeldChargeCount != before.HeldChargeCount ||
		after.GroupCharged[tier1Group] != before.GroupCharged[tier1Group] {
		t.Fatalf("refused release/read-back changed audit or charge: before=%+v after=%+v (%v)", before, after, err)
	}
}
