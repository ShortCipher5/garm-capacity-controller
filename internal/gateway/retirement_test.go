package gateway

import (
	"context"
	"database/sql"
	"errors"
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

// With the trusted source wired, Delete binds the original incarnation and feeds
// the release-once transaction, but the incomplete stock evidence holds: the
// charge stays, no backend delete is issued, and no tombstone is written.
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
			// The precise outstanding gate is exposed without moving accounting.
			req := admission.Request{Key: key, Pool: "pool-a", Host: "host-a", Resources: admission.Resources{CPU: 1000, RAM: 1024, Runners: 1}}
			verdict, err := fx.facade.retirement.RetirementStatus(ctx, req)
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
