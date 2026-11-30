package admission

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

func TestStockPluginReobserveOriginalIncarnationAfterRestart(t *testing.T) {
	ctx := context.Background()
	f := newCreateEvidenceFixture(t, "confirmed", true)
	key := f.request.Key
	if observed, err := f.store.ReobserveOriginalIncarnation(ctx, key, f.client); err == nil || observed.SubjectFingerprint != "" {
		t.Fatal("missing journal adopted a live name", observed, err)
	}
	original, err := f.store.StoreCreateObservation(ctx, f.request, f.observe(t))
	if err != nil {
		t.Fatal(err)
	}
	path := f.store.path
	if err = f.store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := OpenSQLite(path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	before := sqliteSnapshot(t, store)
	match, err := store.ReobserveOriginalIncarnation(ctx, key, f.client)
	if err != nil || match.SubjectFingerprint != original.Observation.Identity.SubjectFingerprint || match.Subject.UUID != evidenceInstanceUUID {
		t.Fatalf("original after restart: %+v %v", match, err)
	}
	checkUnknown := func(client *incusapi.Client) {
		t.Helper()
		if v, err := store.ReobserveOriginalIncarnation(ctx, key, client); err == nil || v != (incusapi.InstanceIdentityObservation{}) {
			t.Fatalf("ambiguous observation accepted: %+v %v", v, err)
		}
	}
	checkUnknown(f.unpinned)
	checkUnknown(nil)
	physical, err := f.unpinned.PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.unpinned.PinPhysicalIdentity(physical); err != nil {
		t.Fatal(err)
	}
	if v, err := store.ReobserveOriginalIncarnation(ctx, key, f.unpinned); err != nil || v.SubjectFingerprint != match.SubjectFingerprint {
		t.Fatal("fresh pinned client did not match the original", err)
	}
	f.generation.Store(evidenceOtherGeneration) // identical name, tags, project, UUID and resource limits
	checkUnknown(f.unpinned)
	f.generation.Store(evidenceGeneration)
	f.instanceUUID.Store(evidenceOtherGeneration) // only the instance UUID changes
	checkUnknown(f.unpinned)
	f.instanceUUID.Store(evidenceInstanceUUID)
	f.instanceMissing.Store(true) // even a genuine named-resource 404 grants nothing
	checkUnknown(f.unpinned)
	if _, err := store.ClaimRetirement(ctx, f.request); !errors.Is(err, ErrRetirementAuthority) {
		t.Fatal("incarnation check authorized a destructive retirement", err)
	}
	after := sqliteSnapshot(t, store)
	if !reflect.DeepEqual(before.Reservations, after.Reservations) || !reflect.DeepEqual(before.Allocated, after.Allocated) || f.writes.Load() != 1 {
		t.Fatal("incarnation diagnostic mutated the instance or returned its charged capacity")
	}
}
