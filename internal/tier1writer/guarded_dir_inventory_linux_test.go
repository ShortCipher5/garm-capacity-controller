//go:build linux

package tier1writer

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

type mismatchedGuardedStockInventory struct{ *garmapi.Client }

func (c mismatchedGuardedStockInventory) Instances(context.Context) ([]gateway.GarmInstance, error) {
	return []gateway.GarmInstance{{PoolID: "ffffffff-ffff-4fff-8fff-ffffffffffff", ProviderName: "stock",
		Name: "foreign", RowID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", SourcePreparationPending: true}}, nil
}

func TestGuardedDirInventoryExpiryAndColdRecovery(t *testing.T) {
	const maximumAge = 4 * time.Second
	ctx := t.Context()
	x := newUnattendedFixture(t, fixtureLayout{inventoryAge: maximumAge, firstKey: func(controller, group, host string) string {
		return nativeidentity.Fingerprint([]byte(controller + "\x00" + group + "\x00" + host))
	}})
	store := x.Server.Store()
	activation, authority, err := store.LookupTier1Activation(ctx)
	if err != nil || len(activation.Spec.BirthScopes) != 2 {
		t.Fatalf("prospective activation: %v", err)
	}
	src := x.f.dirStockSource
	stock, err := garmapi.NewManagedControllerInventory(src.Endpoint, src.ManagedServerKeyPin, src.ManagedControllerID, src.TLS, []string{"stock"})
	if err != nil {
		t.Fatal(err)
	}
	defer stock.Close()
	reconciler := GuardedDirInventoryReconciler{Store: store, Stock: stock, Hosts: map[string]GuardedDirHostInventory{}}
	var mode atomic.Int32
	for _, birth := range activation.Spec.BirthScopes {
		pin := birth.Scope
		var handler http.Handler
		ts, trust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
		handler, err = dirinventory.Handler(nativeidentity.Fingerprint(trust.Certificates[0].Certificate[0]), func(context.Context) (dirinventory.Observation, error) {
			o := dirinventory.Observation{Host: pin.Host, HostIdentitySHA256: pin.HostIdentitySHA256, BootID: birth.BootID, Generations: []dirinventory.Generation{}}
			if pin.Host == "host-b" {
				switch mode.Load() {
				case 1:
					o.Generations = nil
				case 2:
					o.Generations = make([]dirinventory.Generation, 129)
				case 3:
					o.BootID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
				}
			}
			return o, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		client, err := dirinventory.NewClient(dirinventory.ClientConfig{Endpoint: ts.URL, ServerSPKI: nativeidentity.Fingerprint(ts.Certificate().RawSubjectPublicKeyInfo),
			Host: pin.Host, HostIdentitySHA256: pin.HostIdentitySHA256}, trust)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		reconciler.Hosts[pin.Host] = client.Inventory
	}
	read := func() admission.SQLiteSnapshot {
		t.Helper()
		s, err := store.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	refresh := func() {
		t.Helper()
		if err := reconciler.Refresh(ctx); err != nil {
			t.Fatalf("authenticated cold stock plus both physical hosts: %v, hold=%s", err, read().GuardedInventoryHold)
		}
	}
	changeMode := func(operation, mode string) error {
		_, _, err := store.MutateActiveHost(ctx, admission.Tier1WriterEnvelope{
			OperationID: DeterministicOperationID("inventory-test-host", operation), Generation: authority.Generation,
			Role: admission.Tier1RoleOperator, CallerFingerprint: activation.Spec.OperatorClientLeaf,
		}, admission.PolicyChange{Action: "host_mode", Target: "host-a", Mode: mode,
			Revision: admission.PolicyRevision(read().Config), Reason: "review first guarded generation"})
		return err
	}
	if err := changeMode("disable", "disabled"); err != nil {
		t.Fatal(err)
	}
	if err := changeMode("before-authoritative-observation", "enabled"); !errors.Is(err, admission.ErrHostActivation) {
		t.Fatalf("ordinary readiness enabled a prospective host without physical evidence: %v", err)
	}
	refresh()
	if err := changeMode("after-authoritative-observation", "enabled"); err != nil {
		t.Fatalf("verified empty prospective host could not be enabled: %v", err)
	}
	first := read()
	if !first.Ready || first.Allocated.Global.Runners != 0 {
		t.Fatalf("cold snapshot ready=%t charged=%+v", first.Ready, first.Allocated.Global)
	}
	for _, h := range first.Config.Hosts {
		if !h.Healthy || time.Since(h.ObservedAt) > maximumAge {
			t.Fatal("cold readiness lacks a current host observation")
		}
	}
	time.Sleep(time.Until(first.Config.Hosts["host-a"].ObservedAt.Add(maximumAge)) + 10*time.Millisecond)
	if read().Ready {
		t.Fatal("expired guarded-dir observations enabled placement")
	}
	refresh()
	for _, tc := range []struct {
		name, reason string
		mode         int32
		stock        GuardedDirStockInventory
	}{
		{name: "partial physical generation list", reason: admission.GuardedInventoryPhysicalHeld, mode: 1},
		{name: "unbounded physical inventory", reason: admission.GuardedInventoryPhysicalHeld, mode: 2},
		{name: "foreign physical boot", reason: admission.GuardedInventoryIdentityHeld, mode: 3},
		{name: "foreign stock pool", reason: admission.GuardedInventoryIdentityHeld, stock: mismatchedGuardedStockInventory{stock}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			damaged := reconciler
			if tc.stock != nil {
				damaged.Stock = tc.stock
			}
			mode.Store(tc.mode)
			if err := damaged.Refresh(ctx); !errors.Is(err, admission.ErrReconciliation) {
				t.Fatalf("unsafe evidence did not hold: %v", err)
			}
			s := read()
			view, err := store.ReadSnapshot(ctx)
			if err != nil || s.Ready || view.Ready || s.GuardedInventoryHold != tc.reason || view.GuardedInventoryHold != tc.reason || s.Allocated.Global.Runners != 0 {
				t.Fatalf("unhealthy source changed admission or charge: ready=%t hold=%s charged=%+v", s.Ready, s.GuardedInventoryHold, s.Allocated.Global)
			}
		})
		mode.Store(0)
		refresh()
	}
	if read().Epoch <= first.Epoch {
		t.Fatal("recovery did not cross a newly completed barrier")
	}
}
