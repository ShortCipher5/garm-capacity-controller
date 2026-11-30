package admission

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

func TestNamedProject702OriginalEvidenceIsReadOnly(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		version, kind, project string
		ok                     bool
	}{
		{"7.0.2", "container", "runners", true},
		{"7.0.2+patched", "container", "runners", false},
		{"7.0.3", "container", "runners", false},
		{"7.0.2", "virtual-machine", "runners", false},
		{"7.0.2", "container", "other", false},
	} {
		t.Run(tc.version+tc.kind+tc.project, func(t *testing.T) {
			f := newCreateEvidenceVersionFixture(t, "confirmed", true, tc.version, tc.kind, tc.project)
			e := incusapi.IdentityExpectation{Name: "runner-1", ControllerID: "controller-1", PoolID: f.request.Pool, ReservationKey: f.request.Key, CPUMillis: 1000, RAMMiB: 2048}
			initial := sqliteSnapshot(t, f.store)
			if _, err := f.client.ObserveInstanceIdentity(ctx, e); !errors.Is(err, incusapi.ErrUnsupported) {
				t.Fatal("legacy qualification widened", err)
			}
			if _, err := f.unpinned.OriginalEvidenceReader().ObserveInstanceIdentity(ctx, e); !errors.Is(err, incusapi.ErrUnsupported) {
				t.Fatal("unpinned reader", err)
			}
			reader := f.client.OriginalEvidenceReader()
			identity, err := reader.ObserveInstanceIdentity(ctx, e)
			if !tc.ok {
				if err == nil || identity.Valid() {
					t.Fatal("unsupported evidence accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.client.CaptureTerminalOperation(ctx, identity, testOperationID, incusapi.RecoveryCreate); !errors.Is(err, incusapi.ErrUnsupported) {
				t.Fatal("legacy operation gate widened", err)
			}
			if _, err = reader.CaptureTerminalOperation(ctx, identity, testOperationID, incusapi.RecoveryDelete); !errors.Is(err, incusapi.ErrConfiguration) {
				t.Fatal("create reader captured a delete", err)
			}
			proof, err := reader.CaptureTerminalOperation(ctx, identity, testOperationID, incusapi.RecoveryCreate)
			if err != nil {
				t.Fatal(err)
			}
			entry, err := f.store.StoreCreateObservation(ctx, f.request, proof)
			if err != nil || entry.Observation.Identity.Subject.ServerVersion != "7.0.2" {
				t.Fatal(err)
			}
			if _, err = f.store.ReobserveOriginalIncarnation(ctx, f.request.Key, f.client); err != nil {
				t.Fatal(err)
			}
			// Scope is named-project operation capture, not an absence capability.
			if absent, err := f.client.ObserveProjectAbsence(ctx, identity); err == nil || absent.Valid() {
				t.Fatal("7.0.2 unexpected absent observation", err)
			}
			if _, err := f.store.ClaimRetirement(ctx, f.request); !errors.Is(err, ErrRetirementAuthority) {
				t.Fatal(err)
			}
			f.generation.Store(evidenceOtherGeneration)
			if _, err = f.store.ReobserveOriginalIncarnation(ctx, f.request.Key, f.client); err == nil {
				t.Fatal("same-name replacement accepted")
			}
			final := sqliteSnapshot(t, f.store)
			if !reflect.DeepEqual(initial.Allocated, final.Allocated) || !reflect.DeepEqual(initial.Reservations, final.Reservations) || f.writes.Load() != 1 {
				t.Fatal("collection changed accounting or issued mutations")
			}
		})
	}
	if incusapi.SupportsOriginalEvidence("7.0.2", "default") {
		t.Fatal("default project not qualified")
	}
}
