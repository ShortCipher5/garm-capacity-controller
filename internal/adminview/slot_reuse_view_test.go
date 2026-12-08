package adminview

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

// reconcileSlotReuseHold drives one post-barrier listed-identity collection
// through the pinned fake daemon, the same way the gateway reconciliation path
// seals it. A conflicted commit returns the error after durably recording it.
func reconcileSlotReuseHold(t *testing.T, store *admission.SQLiteStore, fake *testsupport.FakeIncus, req admission.Request, wantErr error) {
	t.Helper()
	ctx := context.Background()
	physical, err := fake.Client.PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	binding := admission.HostBinding{Host: req.Host, ServerKeyFingerprint: physical.ServerKeyFingerprint(),
		OriginFingerprint: physical.OriginFingerprint(), ScopeFingerprint: physical.ScopeFingerprint(),
		ServerName: physical.ServerName(), ServerVersion: physical.ServerVersion(), ObservedAt: time.Now()}
	if err := store.BindHostIdentities(ctx, fence, []admission.HostBinding{binding}); err != nil {
		t.Fatal(err)
	}
	if err := fake.Client.PinPhysicalIdentity(physical); err != nil {
		t.Fatal(err)
	}
	list, err := fake.Client.Instances(incusapi.WithInventoryFence(ctx, fence.Nonce))
	if err != nil {
		t.Fatal(err)
	}
	var row admission.InventoryResource
	for _, instance := range list {
		if instance.Name == "runner-1" {
			row = (admission.InventoryResource{ID: instance.Name, Host: req.Host, Pool: req.Pool,
				ReservationKey: req.Key, Resources: req.Resources, State: "idle"}).WithListedIdentity(instance.ListedIdentity)
		}
	}
	if row.ID == "" {
		t.Fatal("fixture instance missing")
	}
	err = store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{
		Hosts:     []admission.HostObservation{{Host: req.Host, ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}},
		Resources: []admission.InventoryResource{row},
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("reconcile returned %v, want %v", err, wantErr)
	}
}

func slotReuseHoldKey(controller, pool, name string) string {
	sum := sha256.Sum256([]byte(controller + "\x00" + pool + "\x00" + name))
	return hex.EncodeToString(sum[:])
}

func TestSlotReuseHoldsDiagnosticsClassification(t *testing.T) {
	now := time.Now().UTC()
	resources := admission.Resources{CPU: 1000, RAM: 2048, Runners: 1}
	records := []admission.SlotReuseHoldRecord{
		{Reservation: admission.Reservation{Request: admission.Request{Key: "key-active", Pool: "pool-a", Host: "host-a", Resources: resources}, State: "creating"}},
		{Reservation: admission.Reservation{Request: admission.Request{Key: "key-identified", Pool: "pool-a", Host: "host-a", Resources: resources}, State: "deleting"},
			InventoryPresent: true, ResourceID: "opaque-inventory-id", RecordedIncarnation: true,
			Instance: "11111111-1111-4111-8111-111111111111", Generation: "22222222-2222-4222-8222-222222222222",
			RecordedEpoch: 7, ObservedAt: now},
		{Reservation: admission.Reservation{Request: admission.Request{Key: "key-conflicted", Pool: "pool-a", Host: "host-a", Resources: resources}, State: "deleting"},
			InventoryPresent: true, ResourceID: "opaque-inventory-id", RecordedConflict: true,
			Instance: "11111111-1111-4111-8111-111111111111", Generation: "22222222-2222-4222-8222-222222222222"},
	}
	view := slotReuseHoldsDiagnostics(records, now)
	if view.Source != "legacy-incarnation-ledger" || !view.ObservedAt.Equal(now) || len(view.Holds) != 3 {
		t.Fatalf("view header: %+v", view)
	}
	wantFlags := []struct {
		linked, recorded, conflict bool
	}{
		{false, false, false},
		{true, true, false},
		{true, false, true},
	}
	for i, hold := range view.Holds {
		// The classifier must decide from the evidence-of-record alone: with no
		// qualified source attached the verdict is always the production
		// fail-closed reason, never a candidate and never a release.
		if hold.SlotReuse.Status != admission.SlotReuseUnsupportedSource || hold.SlotReuse.Detail != "source_class_unqualified" {
			t.Fatalf("hold %d classified outside the durable ledger: %+v", i, hold.SlotReuse)
		}
		if hold.ChargedInventoryLinked != wantFlags[i].linked || hold.RecordedIncarnation != wantFlags[i].recorded ||
			hold.RecordedIncarnationConflict != wantFlags[i].conflict {
			t.Fatalf("hold %d lineage flags: %+v", i, hold)
		}
		if hold.Resources != resources || hold.Pool != "pool-a" || hold.Host != "host-a" {
			t.Fatalf("hold %d identity: %+v", i, hold)
		}
	}
	decoded := map[string]any{}
	data, err := json.Marshal(view.Holds[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	wantKeys := []string{"request_key", "pool", "host", "resources", "state", "charged_inventory_linked", "recorded_incarnation", "recorded_incarnation_conflict", "slot_reuse"}
	for _, key := range wantKeys {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("diagnostic missing %s: %s", key, data)
		}
	}
	if len(decoded) != len(wantKeys) {
		t.Fatalf("diagnostic exposes extra fields: %s", data)
	}
	// Sanitization: recorded incarnation internals, inventory IDs and evidence
	// shapes never reach the operator surface.
	body := string(data)
	for _, leak := range []string{"11111111", "22222222", "opaque-inventory-id", "instance_uuid", "generation", "observed_at", "slot_subject"} {
		if strings.Contains(body, leak) {
			t.Fatalf("diagnostic leaked %q: %s", leak, body)
		}
	}
}

func TestSlotReuseHoldsReadOnlyRoute(t *testing.T) {
	h, store, token := fixture(t)
	ctx := context.Background()
	const path = "/admin/api/v1/slot-reuse-holds"
	if w := request(t, h, "GET", path, ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := request(t, h, "POST", path, token); w.Code != 405 {
		t.Fatal(w.Code)
	}
	if w := request(t, h, "GET", path+"?verbose=1", token); w.Code != 400 {
		t.Fatal(w.Code)
	}
	read := func() SlotReuseHoldsDiagnostics {
		t.Helper()
		before, err := store.ReadSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		w := request(t, h, "GET", path, token)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("charged holds must not be cached")
		}
		after, err := store.ReadSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(before, after) {
			t.Fatal("read mutated ledger")
		}
		var view SlotReuseHoldsDiagnostics
		if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
			t.Fatal(err)
		}
		return view
	}

	// Open admission while binding the fake daemon identity: a host with prior
	// charges can never be bound, so this happens before any hold exists.
	fake := testsupport.NewFakeIncus(t, "fixture-host-a")
	physical, err := fake.Client.PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BindHostIdentities(ctx, fence, []admission.HostBinding{{Host: "host-a",
		ServerKeyFingerprint: physical.ServerKeyFingerprint(), OriginFingerprint: physical.OriginFingerprint(),
		ScopeFingerprint: physical.ScopeFingerprint(), ServerName: physical.ServerName(),
		ServerVersion: physical.ServerVersion(), ObservedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	if err := fake.Client.PinPhysicalIdentity(physical); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{Host: "host-a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}}}); err != nil {
		t.Fatal(err)
	}
	key := slotReuseHoldKey("controller-1", "pool-a", "runner-1")
	req := admission.Request{Key: key, Host: "host-a", Pool: "pool-a", Resources: admission.Resources{CPU: 1000, RAM: 2048, Runners: 1}}
	if _, err := store.Admit(ctx, req); err != nil {
		t.Fatal(err)
	}
	view := read()
	if len(view.Holds) != 1 || view.Holds[0].RequestKey != key || view.Holds[0].State != "creating" ||
		view.Holds[0].ChargedInventoryLinked || view.Holds[0].RecordedIncarnation {
		t.Fatalf("unlinked hold: %+v", view.Holds)
	}
	if view.Holds[0].SlotReuse.Status != admission.SlotReuseUnsupportedSource || view.Holds[0].SlotReuse.Detail != "source_class_unqualified" {
		t.Fatalf("charged hold reason: %+v", view.Holds[0].SlotReuse)
	}

	// Physically create the runner and reconcile its sealed listed identity.
	if _, err := fake.Client.Create(ctx, incusapi.InstanceSpec{Name: "runner-1", Type: "container", Profiles: []string{"runner-base"},
		ImageFingerprint: strings.Repeat("a", 64), CPUMillis: req.Resources.CPU, RAMMiB: req.Resources.RAM,
		UserData: "#cloud-config\nfixture-userdata", ControllerID: "controller-1", PoolID: req.Pool, ReservationKey: req.Key}); err != nil {
		t.Fatal(err)
	}
	reconcileSlotReuseHold(t, store, fake, req, nil)
	view = read()
	if len(view.Holds) != 1 || !view.Holds[0].ChargedInventoryLinked || !view.Holds[0].RecordedIncarnation ||
		view.Holds[0].RecordedIncarnationConflict || view.Holds[0].SlotReuse.Status != admission.SlotReuseUnsupportedSource {
		t.Fatalf("identified hold: %+v", view.Holds)
	}

	// Same display name, different immutable generation: the charge stays, the
	// row is permanently re-opaqued, and the reason surface says so.
	fake.SetIncarnationDrift(true)
	reconcileSlotReuseHold(t, store, fake, req, admission.ErrReconciliation)
	view = read()
	if len(view.Holds) != 1 || view.Holds[0].RecordedIncarnation || !view.Holds[0].RecordedIncarnationConflict ||
		!view.Holds[0].ChargedInventoryLinked {
		t.Fatalf("conflicted hold: %+v", view.Holds)
	}
	if view.Holds[0].SlotReuse.Status != admission.SlotReuseUnsupportedSource || view.Holds[0].SlotReuse.Detail != "source_class_unqualified" {
		t.Fatalf("conflicted hold reason: %+v", view.Holds[0].SlotReuse)
	}
	body, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"11111111", "22222222", "33333333", "volatile.uuid", "fixture-host-a", "fake-incus-daemon"} {
		if strings.Contains(string(body), leak) {
			t.Fatalf("view leaked %q: %s", leak, body)
		}
	}
}
