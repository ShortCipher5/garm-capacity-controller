package admission

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

func TestRecordedDeleteAfterRestartWithoutLiveGuest(t *testing.T) {
	ctx := context.Background()
	f := retirementFixture(t)
	key := f.request.Key
	if _, err := f.store.RequestRetirement(ctx, f.request); err != nil {
		t.Fatal(err)
	}
	if held, err := f.store.RefreshSubmittedRetirement(ctx, key, nil); err != nil || held.State != "authority_blocked" {
		t.Fatal(held, err)
	}
	// FUTURE owner fixture: no runtime path creates a destructive claim.
	const id = "44444444-4444-4444-8444-444444444444"
	p := RetirementPermit{key: key, attempt: evidenceOtherGeneration}
	if _, err := f.store.db.Exec("INSERT INTO retirement_attempts(request_key,attempt_id,state) VALUES(?,?,'unknown')", key, p.attempt); err != nil {
		t.Fatal(err)
	}
	if held, err := f.store.RefreshSubmittedRetirement(ctx, key, nil); err != nil || held.State != "unknown" {
		t.Fatal(held, err)
	}
	if err := f.store.RecordRetirementSubmission(ctx, p, id); err != nil {
		t.Fatal(err)
	}
	path := f.store.path
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSQLite(path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	before := sqliteSnapshot(t, s)
	f.instanceMissing.Store(true)
	f.kind.Store("Deleting instance")
	for _, c := range []*incusapi.Client{nil, f.unpinned, f.client} {
		// The first two have no enrolled route. The last is correctly pinned
		// but its retained-operation handle is not visible yet (404).
		if v, err := s.RefreshSubmittedRetirement(ctx, key, c); err == nil || v.State != "submitted" || v.OperationID != id {
			t.Fatalf("unknown result was promoted: %v %v", v.State, err)
		}
	}
	other := retirementFixture(t)
	other.operation.Store(id)
	other.kind.Store("Deleting instance")
	if _, err := s.RefreshSubmittedRetirement(ctx, key, other.client); err == nil {
		t.Fatal("foreign backend offered matching operation")
	}
	f.operation.Store(id)
	f.kind.Store("Creating instance")
	if _, err := s.RefreshSubmittedRetirement(ctx, key, f.client); err == nil {
		t.Fatal("wrong operation kind")
	}
	f.kind.Store("Deleting instance")
	v, err := s.RefreshSubmittedRetirement(ctx, key, f.client)
	if err != nil || v.State != "terminal_observed" || v.RecoveryAction != "retain_charge_await_qualified_finalizer" {
		t.Fatal(v.State, err)
	}
	// Tombstoned operation may already be purged on second delivery.
	f.operation.Store(testOperationID)
	v, err = s.RefreshSubmittedRetirement(ctx, key, nil)
	if err != nil || v.State != "terminal_observed" || v.OperationID != id {
		t.Fatal(v.State, err)
	}
	if _, err := s.LookupRelease(ctx, key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	after := sqliteSnapshot(t, s)
	if !reflect.DeepEqual(before.Allocated, after.Allocated) || !reflect.DeepEqual(before.Reservations, after.Reservations) || !reflect.DeepEqual(before.Inventory, after.Inventory) || f.writes.Load() != 1 {
		t.Fatal("recovery released a charge or issued a backend mutation")
	}
	if _, err := s.ClaimRetirement(ctx, f.request); !errors.Is(err, ErrRetirementAuthority) {
		t.Fatal(err)
	}
}

func TestRecoveryRejectsMalformedAttempt(t *testing.T) {
	for _, tc := range []struct{ state, op, saved string }{
		{"unknown", evidenceGeneration, ""},
		{"submitted", testOperationID, ""},
		{"submitted", evidenceGeneration, "junk"},
		{"terminal_observed", evidenceGeneration, "{}"},
	} {
		t.Run(tc.state+tc.op+tc.saved, func(t *testing.T) {
			ctx := context.Background()
			f := retirementFixture(t)
			if _, err := f.store.RequestRetirement(ctx, f.request); err != nil {
				t.Fatal(err)
			}
			if _, err := f.store.db.Exec("INSERT INTO retirement_attempts(request_key,attempt_id,state,operation_id,observation) VALUES(?,?,?,?,?)", f.request.Key, evidenceOtherGeneration, tc.state, tc.op, []byte(tc.saved)); err != nil {
				t.Fatal(err)
			}
			if v, err := f.store.RefreshSubmittedRetirement(ctx, f.request.Key, nil); !errors.Is(err, ErrConflict) || v.State != "" {
				t.Fatal(v.State, err)
			}
		})
	}
}

func TestRecordingDeleteRequiresExactEmptySubmittedAttempt(t *testing.T) {
	const operation = "44444444-4444-4444-8444-444444444444"
	for _, tc := range []struct{ state, saved string }{{"unknown", ""}, {"submitted", "unverified"}} {
		t.Run(tc.state, func(t *testing.T) {
			ctx := context.Background()
			f := retirementFixture(t)
			if _, err := f.store.RequestRetirement(ctx, f.request); err != nil {
				t.Fatal(err)
			}
			if _, err := f.store.db.Exec("INSERT INTO retirement_attempts(request_key,attempt_id,state,operation_id,observation) VALUES(?,?,?,?,?)", f.request.Key, evidenceOtherGeneration, tc.state, operation, []byte(tc.saved)); err != nil {
				t.Fatal(err)
			}
			f.kind.Store("Deleting instance")
			f.operation.Store(operation)
			prior, err := f.client.ObserveInstanceIdentity(ctx, incusapi.IdentityExpectation{Name: "runner-1", ControllerID: "controller-1", PoolID: f.request.Pool, ReservationKey: f.request.Key, CPUMillis: 1000, RAMMiB: 2048})
			if err != nil {
				t.Fatal(err)
			}
			buf, err := f.client.CaptureTerminalOperation(ctx, prior, operation, incusapi.RecoveryDelete)
			if err != nil {
				t.Fatal(err)
			}
			if err = f.store.StoreRetirementObservation(ctx, f.request.Key, buf); !errors.Is(err, ErrConflict) {
				t.Fatal("promoted damaged attempt", err)
			}
			var state string
			var saved []byte
			if err = f.store.db.QueryRow("SELECT state,observation FROM retirement_attempts WHERE request_key=?", f.request.Key).Scan(&state, &saved); err != nil || state != tc.state || string(saved) != tc.saved {
				t.Fatal(state, err)
			}
		})
	}
}
