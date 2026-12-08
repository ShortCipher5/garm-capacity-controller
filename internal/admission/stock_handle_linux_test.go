package admission

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// The caller supplies actual admitted original stock/JIT evidence, real TLS
// readbacks from the loopback fixture, and an original DispatchPermit. No
// protected evidence is synthesized from fields just to test this journal.
func exerciseStockCreateHandleJournal(t *testing.T, s *SQLiteStore, authority StockProviderAuthority, permit DispatchPermit) {
	t.Helper()
	ctx := context.Background()
	const row = "33333333-3333-4333-8333-333333333333"

	wrong := authority
	wrong.ClientFingerprint = strings.Repeat("f", 64)
	if result, err := s.RecordStockCreateHandle(ctx, wrong, permit); !errors.Is(err, ErrStockCreateHandle) || result.Handle.String() != "" {
		t.Fatal("different stock leaf issued a handle", err)
	}
	if result, err := s.RecordStockCreateHandle(ctx, authority, DispatchPermit{}); !errors.Is(err, ErrStockCreateHandle) || result.Handle.String() != "" {
		t.Fatal("empty original permit issued a handle", err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER fail_stock_handle_audit BEFORE INSERT ON audit
WHEN NEW.kind='offline_stock_create_handle_recorded' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if result, err := s.RecordStockCreateHandle(ctx, authority, permit); err == nil || result.Handle.String() != "" {
		t.Fatal("partial audit failure claimed a handle", err)
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM offline_stock_create_handles").Scan(&n); err != nil || n != 0 {
		t.Fatalf("partial charge mapping: %d: %v", n, err)
	}
	if _, err := s.db.Exec("DROP TRIGGER fail_stock_handle_audit"); err != nil {
		t.Fatal(err)
	}

	checkDeleting := func() {
		t.Helper()
		if err := s.RecordState(ctx, permit.ReservationKey(), "deleting"); err != nil {
			t.Fatal(err)
		}
		if got, err := s.RecordStockCreateHandle(ctx, authority, permit); !errors.Is(err, ErrStockCreateHandle) || got.Handle.String() != "" {
			t.Fatal("deleting reservation issued an original CREATE handle", err)
		}
	}
	checkDeleting()
	if err := s.db.QueryRow("SELECT count(*) FROM offline_stock_create_handles").Scan(&n); err != nil || n != 0 {
		t.Fatalf("deleting reservation left partial issuance: %d: %v", n, err)
	}
	if err := s.RecordState(ctx, permit.ReservationKey(), "creating"); err != nil {
		t.Fatal(err)
	}

	other, err := OpenSQLite(s.path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	var wg sync.WaitGroup
	var issued [8]StockCreateHandleRecord
	var errs [8]error
	for i := range issued {
		wg.Add(1)
		store := s
		if i%2 != 0 {
			store = other
		}
		go func(i int) {
			defer wg.Done()
			issued[i], errs[i] = store.RecordStockCreateHandle(ctx, authority, permit)
		}(i)
	}
	wg.Wait()
	first := issued[0]
	for i, err := range errs {
		if err != nil || issued[i] != first {
			t.Fatalf("original permit retry %d returned a different result: %v", i, err)
		}
	}
	if first.Handle.String() == "" || first.Authority != authority || first.PermitID != permit.ID() || first.RequestKey != permit.ReservationKey() || first.StockInstanceID != row || first.CreateOperationID != nativeCreateOp || first.StartOperationID != nativeStartOp || first.ResourceID != nativeResource || first.NativeName != "job-runner" || first.StockSourceIdentity == "" || first.DomainID == "" || first.Host != "a" || first.HostBindingSequence <= 0 {
		t.Fatal("missing exact original identity in durable handle")
	}
	if err := s.db.QueryRow("SELECT count(*) FROM audit WHERE kind=?", stockCreateHandleAudit).Scan(&n); err != nil || n != 1 {
		t.Fatalf("issued more than one operation handle: %d: %v", n, err)
	}
	got, err := other.LookupStockCreateHandle(ctx, authority, first.Handle)
	if err != nil || got != first {
		t.Fatal("reopened handle lost exact historical binding", err)
	}
	for _, change := range []func(*StockProviderAuthority){
		func(a *StockProviderAuthority) { a.Controller += "-other" },
		func(a *StockProviderAuthority) { a.PoolID += "-other" },
		func(a *StockProviderAuthority) { a.ProviderName += "-other" },
		func(a *StockProviderAuthority) { a.ClientFingerprint = wrong.ClientFingerprint },
	} {
		bad := authority
		change(&bad)
		if got, err := other.LookupStockCreateHandle(ctx, bad, first.Handle); !errors.Is(err, ErrStockCreateHandle) || got.Handle.String() != "" {
			t.Fatal("original identifier accepted outside its exact original authority", err)
		}
	}
	unknown, err := stockhandle.New()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := other.LookupStockCreateHandle(ctx, authority, unknown); !errors.Is(err, ErrStockCreateHandle) || got.Handle.String() != "" {
		t.Fatal("unknown handle became absence or another record", err)
	}
	checkDeleting()
	if got, err := other.LookupStockCreateHandle(ctx, authority, first.Handle); err != nil || got != first {
		t.Fatal("blocked issuance replay changed historical lookup", err)
	}
	if err := s.RecordState(ctx, permit.ReservationKey(), "creating"); err != nil {
		t.Fatal(err)
	}
	archived := filepath.Join(sqliteBackupDir(t), "stock-handle-archive.db")
	if err := s.BackupSQLite(ctx, archived); err != nil {
		t.Fatal(err)
	}
	archive, err := OpenSQLite(archived, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	if got, err := archive.LookupStockCreateHandle(ctx, authority, first.Handle); !errors.Is(err, ErrStockCreateHandle) || got.Handle.String() != "" {
		t.Fatal("an offline qualification archive became a usable lookup authority", err)
	}
	if got, err := archive.RecordStockCreateHandle(ctx, authority, permit); !errors.Is(err, ErrStockCreateHandle) || got.Handle.String() != "" {
		t.Fatal("an offline qualification archive became an issuance authority", err)
	}
	if _, err := s.db.Exec("UPDATE offline_stock_create_handles SET handle=?", unknown.String()); err == nil {
		t.Fatal("handle can replace original")
	}
	if _, err := s.db.Exec("DELETE FROM offline_stock_create_handles"); err == nil {
		t.Fatal("handle can lose permanent history")
	}
}

func TestStockCreateHandleIdentityRequiresNonNilCanonicalUUID(t *testing.T) {
	for _, candidate := range []string{"00000000-0000-0000-0000-000000000000", "33333333-3333-4333-8333-33333333333A", "current-name", ""} {
		if stockCreateHandleUUID(candidate) {
			t.Fatalf("accepted invalid immutable identity: %q", candidate)
		}
	}
	if !stockCreateHandleUUID("33333333-3333-4333-8333-333333333333") {
		t.Fatal("refused canonical nonnil UUID")
	}
}
