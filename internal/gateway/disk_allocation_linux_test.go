package gateway

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
	"testing"
	"time"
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

// The GARM and Incus metadata reads are independent. This source switches the
// pool after the first authenticated row lookup but before Incus is consulted.
type diskPoolSwitchSource struct {
	*mutablePreparationSource
	switched bool
}

func (s *diskPoolSwitchSource) Instances(ctx context.Context) ([]GarmInstance, error) {
	rows, err := s.mutablePreparationSource.Instances(ctx)
	if err == nil && !s.switched {
		s.pool.EntityID = automaticOtherGeneration
		s.switched = true
	}
	return rows, err
}

func TestDiskAllocationRejectsPoolReassignmentDuringRead(t *testing.T) {
	f := automaticFixture(t, "", nil)
	ctx := t.Context()
	if _, err := f.facade.Create(ctx, bootstrap("runner-1", "pool-a")); err != nil {
		t.Fatal(err)
	}
	src := f.facade.preparationSource.(*mutablePreparationSource)
	src.rows[0].State, src.rows[0].ProviderID = "running", "runner-1"
	k := key("controller-a", "pool-a", "runner-1")
	if _, err := f.facade.ObserveDiskAllocation(ctx, "host-a", k); err != nil {
		t.Fatalf("positive control rejected: %v", err)
	}
	reassigned := &diskPoolSwitchSource{mutablePreparationSource: src}
	f.facade.preparationSource = reassigned
	got, err := f.facade.ObserveDiskAllocation(ctx, "host-a", k)
	if !reassigned.switched || err == nil || got != (diskallocation.Receipt{}) {
		t.Fatalf("reassigned pool must not yield original allocation: switched=%t receipt=%+v err=%v", reassigned.switched, got, err)
	}
	if f.posts.Load() != 1 {
		t.Fatal("read dispatched work")
	}
}

func TestDiskAllocationNameOnlyAndSameRowRecreationDoNotProveOriginal(t *testing.T) {
	f := automaticFixture(t, "", nil)
	ctx := t.Context()
	src := f.facade.preparationSource.(*mutablePreparationSource)
	k := key("controller-a", "pool-a", "runner-1")
	original := src.rows[0]
	src.rows[0].State, src.rows[0].ProviderID = "running", "runner-1"
	if got, err := f.facade.ObserveDiskAllocation(ctx, "host-a", k); err == nil || got != (diskallocation.Receipt{}) || f.posts.Load() != 0 {
		t.Fatalf("stock name without original CREATE must not yield proof: %+v %v", got, err)
	}
	src.rows[0] = original
	if _, err := f.facade.Create(ctx, bootstrap("runner-1", "pool-a")); err != nil {
		t.Fatal(err)
	}
	src.rows[0].State, src.rows[0].ProviderID = "running", "runner-1"
	birth, err := f.facade.ObserveDiskAllocation(ctx, "host-a", k)
	if err != nil {
		t.Fatalf("positive control rejected: %v", err)
	}
	// Even a successor reusing the name, original GARM row, copied reservation
	// labels and volatile UUIDs cannot inherit a different creation timestamp.
	f.mu.Lock()
	f.createdAt = birth.Created.Add(time.Second).Format(time.RFC3339Nano)
	f.mu.Unlock()
	if got, err := f.facade.ObserveDiskAllocation(ctx, "host-a", k); err == nil || got != (diskallocation.Receipt{}) || f.posts.Load() != 1 {
		t.Fatalf("same-name successor admitted or dispatched: %+v %v", got, err)
	}
}
