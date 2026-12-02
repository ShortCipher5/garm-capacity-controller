package admission

import (
	"context"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

func TestScopedStockDeleteReadRefusesAuthenticHistoricalHandleWithoutCurrentProof(t *testing.T) {
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, func(t *testing.T, s *SQLiteStore, authority StockProviderAuthority, permit DispatchPermit) {
		t.Helper()
		ctx := t.Context()
		issued, err := s.RecordStockCreateHandle(ctx, authority, permit)
		if err != nil || issued.Handle.String() == "" {
			t.Fatalf("fixture failed to issue its authentic original handle: %v", err)
		}
		reopened, err := OpenSQLite(s.path, Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		var before int64
		if err := reopened.db.QueryRow("SELECT MAX(sequence) FROM audit").Scan(&before); err != nil {
			t.Fatal(err)
		}

		readCount := 0
		read := func(ctx context.Context, scope StockProviderAuthority, h stockhandle.Handle) (StockDeleteHandleObservation, error) {
			readCount++
			history, err := reopened.LookupStockCreateHandle(ctx, scope, h)
			if err != nil || history != issued {
				t.Fatalf("fixture did not retain its authentic original CREATE correlation: %v", err)
			}
			original := StockDeleteReadSubject{
				Authority: history.Authority, PermitID: history.PermitID, RequestKey: history.RequestKey,
				Host: history.Host, HostBindingSequence: history.HostBindingSequence, DomainID: history.DomainID,
				NativeName: history.NativeName, ResourceID: history.ResourceID,
				CreateOperationID: history.CreateOperationID, StartOperationID: history.StartOperationID,
				StockInstanceID: history.StockInstanceID, StockSourceIdentity: history.StockSourceIdentity,
			}
			if validStockDeleteReadSubject(original) {
				t.Fatal("original CREATE and START correlation masqueraded as an independent incarnation")
			}
			// This actually read line of history carries no current physical
			// observation, hold disposition or independently retained Generation.
			// The fixture must not manufacture any of those even on the good handle.
			return StockDeleteHandleObservation{Handle: history.Handle,
				DurableOriginal: original, Disposition: StockDeleteReadUnknown}, nil
		}
		if err := CheckStockDeleteHandle(ctx, authority, issued.Handle.String(), read); !errors.Is(err, ErrStockDeleteIdentity) || readCount != 1 {
			t.Fatalf("historical handle became current DELETE identity: %d %v", readCount, err)
		}
		var after int64
		if err := reopened.db.QueryRow("SELECT MAX(sequence) FROM audit").Scan(&after); err != nil || before != after {
			t.Fatalf("historical read modified the authorization ledger: %d -> %d: %v", before, after, err)
		}
		retained, err := reopened.LookupStockCreateHandle(ctx, authority, issued.Handle)
		if err != nil || retained != issued {
			t.Fatalf("read refusal consumed or replaced the original handle: %v", err)
		}
	})
}
