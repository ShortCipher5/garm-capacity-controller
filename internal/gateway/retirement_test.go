package gateway

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func retirementSourceFixture(t *testing.T, oneJobEphemeral []string) *deleteFixture {
	t.Helper()
	fx := deleteTestFixture(t)
	source, err := NewRetirementSource(fx.store, oneJobEphemeral)
	if err != nil {
		t.Fatal(err)
	}
	fx.facade.SetRetirementSource(source)
	return fx
}

// The configured source has no observer. Delete and direct source entry both
// refuse before creating an intent, changing the reservation or reaching the
// backend. An existing legacy intent remains visible to diagnostics.
func TestWiredRetirementSourceHoldsIncompleteEvidence(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		pools  []string
		status admission.SlotReuseStatus
		detail string
	}{
		{"declared ephemeral holds at job settlement", []string{"pool-a"}, admission.SlotReuseAwaitingJobSettlement, "accepted_work_not_settled"},
		{"undeclared runner class is out of scope", nil, admission.SlotReuseUnsupportedSource, "runner_class_out_of_scope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := retirementSourceFixture(t, tc.pools)
			key := key("controller-a", "pool-a", "runner-1")
			before, err := fx.store.Snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			req := before.Reservations[key].Request
			if _, err := fx.facade.retirement.retire(ctx, req); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("observerless direct entry: %v", err)
			}
			for attempt := 0; attempt < 2; attempt++ {
				receipt, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-1")
				if !errors.Is(err, ErrUnavailable) || receipt.Outcome != "" {
					t.Fatalf("incomplete evidence must hold: %+v %v", receipt, err)
				}
			}
			if chargedRunners(t, fx.store) != 1 || fx.fake.Deletes.Load() != 0 || fx.fake.DeletePolls.Load() != 0 {
				t.Fatal("held retirement changed charge or touched the backend")
			}
			if _, err := fx.store.LookupRelease(ctx, key); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("held retirement wrote a tombstone: %v", err)
			}
			after, err := fx.store.Snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before.Reservations[key], after.Reservations[key]) ||
				!reflect.DeepEqual(before.Audit, after.Audit) {
				t.Fatal("observerless retirement changed reservation or audit")
			}
			if _, err := fx.store.RecoverRetirement(ctx, key); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("observerless retirement created intent: %v", err)
			}
			source := fx.facade.retirement
			if _, err := source.RetirementStatus(ctx, req); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("status invented missing intent: %v", err)
			}
			fx.facade.SetRetirementSource(nil)
			if _, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-1"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("legacy delete: %v", err)
			}
			if held, err := fx.store.RecoverRetirement(ctx, key); err != nil || held.State != "authority_blocked" {
				t.Fatalf("legacy intent differs: %+v %v", held, err)
			}
			verdict, err := source.RetirementStatus(ctx, req)
			if err != nil || verdict.Status != tc.status || verdict.Detail != tc.detail {
				t.Fatalf("hold status %+v %v, want %s/%s", verdict, err, tc.status, tc.detail)
			}
		})
	}
}

// A same-name replacement or a merely-gone runner (Incus 404 / missing GARM row)
// must never release the slot on its own; the original incarnation binding holds.
func TestWiredRetirementSourceNeverReleasesReplacementOrAbsence(t *testing.T) {
	ctx := context.Background()
	fx := retirementSourceFixture(t, []string{"pool-a"})
	// The backend instance disappears (as after an external/forced delete).
	fx.fake.SetGuestVisible(false)
	if _, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-1"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("absent guest must not release on its own: %v", err)
	}
	if chargedRunners(t, fx.store) != 1 {
		t.Fatal("absence released the charge")
	}
	// Incarnation drift (a different object now answers to the name) also holds.
	fx.fake.SetGuestVisible(true)
	fx.fake.SetIncarnationDrift(true)
	if _, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-1"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("incarnation drift must hold: %v", err)
	}
	if chargedRunners(t, fx.store) != 1 || fx.fake.Deletes.Load() != 0 {
		t.Fatal("replacement changed charge or touched the backend")
	}
	if _, err := fx.store.LookupRelease(ctx, key("controller-a", "pool-a", "runner-1")); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("replacement wrote a tombstone")
	}
}
