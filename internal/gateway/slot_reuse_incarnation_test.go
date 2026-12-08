package gateway

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmprotocol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	common "github.com/cloudbase/garm-provider-common/params"
)

// turnoverFacade drives the real pinned client against a fake daemon so
// gateway reconciliation seals genuine listed identities behind the barrier.
// The fake reports the fixed fixture incarnation until the drift knob flips,
// modelling a same-name delete/recreate with a different immutable generation.
func turnoverFacade(t *testing.T) (*Facade, *admission.SQLiteStore, *testsupport.FakeIncus) {
	t.Helper()
	budget := admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}
	config := admission.Config{Global: budget, Hosts: map[string]admission.Host{"host-a": {Budget: budget, Mode: "enabled", ObservedAt: time.Now()}}, Pools: map[string]admission.Pool{"pool-a": {Budget: budget, Hosts: []string{"host-a"}}}, MaxObservationAge: time.Minute}
	store, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	fake := testsupport.NewFakeIncus(t, "fixture-host-a")
	policy := PoolPolicy{Host: "host-a", CPU: 1000, RAM: 1024, Flavor: "bounded-small", Image: "pinned-linux", Fingerprint: strings.Repeat("a", 64), Profiles: []string{"runner-base"}, Type: "container", Arch: common.Amd64}
	f, err := New(context.Background(), store, "controller-a", map[string]PoolPolicy{"pool-a": policy}, map[string]Backend{"host-a": fake.Client})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Reconcile(context.Background(), garmRows{}); err != nil {
		t.Fatal(err)
	}
	return f, store, fake
}

func TestReconcileSameNameGenerationTurnoverKeepsConflictCharged(t *testing.T) {
	ctx := context.Background()
	f, store, fake := turnoverFacade(t)
	preflight(t, f, "runner-1", "pool-a")
	hold := admission.Request{Key: key("controller-a", "pool-a", "runner-1"), Pool: "pool-a", Host: "host-a", Resources: admission.Resources{CPU: 1000, RAM: 1024, Runners: 1}}
	spec := incusapi.InstanceSpec{Name: "runner-1", Type: "container", Profiles: []string{"runner-base"}, ImageFingerprint: strings.Repeat("a", 64), CPUMillis: hold.Resources.CPU, RAMMiB: hold.Resources.RAM, UserData: "#cloud-config\nfixture-userdata", ControllerID: "controller-a", PoolID: hold.Pool, ReservationKey: hold.Key}
	if _, err := fake.Client.Create(ctx, spec); err != nil {
		t.Fatal(err)
	}
	rows := garmRows{{Name: "runner-1", ProviderID: "runner-1", PoolID: "pool-a", State: "running", Idle: true}}

	// First barrier: the listed row identifies the original generation and the
	// hold is charged exactly once through the ledger.
	if err := f.Reconcile(ctx, rows); err != nil {
		t.Fatal(err)
	}
	state, err := store.Snapshot(ctx)
	if err != nil || !state.Ready || state.Allocated.Global != hold.Resources || state.Allocated.Hosts[hold.Host] != hold.Resources || state.Allocated.Pools[hold.Pool] != hold.Resources {
		t.Fatalf("first barrier: %+v %v", state.Allocated, err)
	}
	records, err := store.ReadSlotReuseHolds(ctx)
	if err != nil || len(records) != 1 {
		t.Fatalf("holds: %+v %v", records, err)
	}
	if records[0].Reservation.Request != hold || records[0].RecordedEpoch != state.Epoch || !records[0].RecordedIncarnation || records[0].RecordedConflict {
		t.Fatalf("recorded incarnation: %+v", records[0])
	}

	// Same-name turnover: delete/recreate presents a different immutable
	// generation for the same charged display name.
	fake.SetAbsenceLying(true)
	deletion, err := fake.Client.Delete(ctx, "runner-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := fake.Client.WaitDeletion(ctx, deletion); err != nil {
		t.Fatal(err)
	}
	if _, err := fake.Client.Create(ctx, spec); err != nil {
		t.Fatal(err)
	}
	fake.SetIncarnationDrift(true)
	if err := f.Reconcile(ctx, rows); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("conflicting incarnation must close the barrier: %v", err)
	}

	// The conflicting incarnation keeps its charge opaque: allocation vectors
	// are unchanged, the tombstone stays absent, and the row reports the
	// recorded conflict instead of the new subject.
	after, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.Ready {
		t.Fatal("conflicting incarnation reopened admission")
	}
	if !reflect.DeepEqual(after.Allocated, state.Allocated) || len(after.Inventory) != 1 || after.Inventory[0].ReservationKey != hold.Key {
		t.Fatalf("turnover changed the charge: %+v", after)
	}
	if _, err := store.LookupRelease(ctx, hold.Key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("turnover wrote a release tombstone: %v", err)
	}
	records, err = store.ReadSlotReuseHolds(ctx)
	if err != nil || len(records) != 1 {
		t.Fatalf("holds after turnover: %+v %v", records, err)
	}
	if records[0].RecordedIncarnation || !records[0].RecordedConflict || records[0].RecordedEpoch != 0 ||
		records[0].Instance != "11111111-1111-4111-8111-111111111111" || records[0].Generation != "22222222-2222-4222-8222-222222222222" {
		t.Fatalf("conflict must re-opaque the row and retain the original pair: %+v", records[0])
	}

	// The durable conflict survives retries and restarts of reconciliation:
	// no retry releases credit or admits replacement work.
	if err := f.Reconcile(ctx, rows); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("retry released the conflict: %v", err)
	}
	if retry, _ := store.Snapshot(ctx); !reflect.DeepEqual(retry.Allocated, state.Allocated) || retry.Ready {
		t.Fatalf("retry changed accounting: %+v", retry.Allocated)
	}
	replacement := garmprotocol.Request{Protocol: garmprotocol.Version, Name: "runner-2", PoolID: "pool-a"}
	exit, _, err := f.Admit(ctx, replacement)
	if err != nil || exit != garmprotocol.DeferredExitCode {
		t.Fatalf("conflict admitted replacement work: exit %d %v", exit, err)
	}
	if charged, err := store.ReadCapacityStates(ctx); err != nil || charged.Total != hold.Resources {
		t.Fatalf("charged view changed: %+v %v", charged.Total, err)
	}
}
