package gateway

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
	"testing"
)

func TestDiskAllocationRequiresOriginalDispatchBirthAndFreshSources(t *testing.T) {
	f := automaticFixture(t, "", nil)
	ctx := context.Background()
	k := key("controller-a", "pool-a", "runner-1")
	no := func(host string) {
		t.Helper()
		if got, e := f.facade.ObserveDiskAllocation(ctx, host, k); e == nil || got != (diskallocation.Receipt{}) {
			t.Fatal("no qualified read was expected", got, e)
		}
	}
	no("host-a")
	if _, e := f.facade.Create(ctx, bootstrap("runner-1", "pool-a")); e != nil {
		t.Fatal(e)
	}
	source := f.facade.preparationSource.(*mutablePreparationSource)
	no("host-a")
	source.rows[0].State = "running"
	source.rows[0].ProviderID = "runner-1"
	birth, e := f.facade.ObserveDiskAllocation(ctx, "host-a", k)
	if e != nil || birth.Operation != operation || birth.UUID != automaticUUID || birth.Generation != automaticGeneration || birth.StockInstance != source.rows[0].RowID || birth.Reservation != k {
		t.Fatalf("actual TLS CREATE and original GARM row did not match: %+v %v", birth, e)
	}
	no("host-b")
	orig := source.rows[0]
	source.rows = append(source.rows, orig)
	no("host-a")
	source.rows = source.rows[:1]
	source.rows[0].RowID = automaticOtherGeneration
	no("host-a")
	source.rows[0] = orig
	source.rows[0].State = "pending_delete"
	no("host-a")
	source.rows[0] = orig
	source.rows[0].ProviderName = "other"
	no("host-a")
	source.rows[0] = orig
	f.mu.Lock()
	f.configs["runner-1"]["user.garm-capacity.reservation"] = "other"
	f.mu.Unlock()
	no("host-a")
	if f.posts.Load() != 1 {
		t.Fatal("read path dispatched work")
	}
}
