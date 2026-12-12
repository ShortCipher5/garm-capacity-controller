package admission

import (
	"database/sql"
	"fmt"
	"testing"
	"time"
)

func TestGuardedDirRunnerTelemetryUsesJournalWithoutChangingCharges(t *testing.T) {
	store := sqliteFixtureStore(t, fixture(time.Now()), true)
	ctx := t.Context()
	keys := []string{"active", "awaiting-retirement", "awaiting-start", "provisioning"}
	for _, key := range keys {
		if _, err := store.Admit(ctx, request(key)); err != nil {
			t.Fatal(err)
		}
	}
	// Isolate projection semantics by seeding disposable journal rows. The
	// installed lifecycle tests exercise authenticated evidence ingestion.
	if err := store.transaction(ctx, func(tx *sql.Tx) error {
		if err := initGuardedDirCatalog(tx); err != nil {
			return err
		}
		if err := initDirJobs(tx); err != nil {
			return err
		}
		for i, key := range keys {
			if _, err := tx.Exec(`INSERT INTO guarded_dir_charges VALUES(?,?,?,?,1,'{}')`, key,
				fmt.Sprintf("%064x", i+1), fmt.Sprintf("%064x", i+10), fmt.Sprintf("%064x", i+20)); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`INSERT INTO guarded_dir_identity_events VALUES
 ('active','started','{}',?), ('awaiting-retirement','started','{}',?)`, fmt.Sprintf("%064x", 31), fmt.Sprintf("%064x", 32)); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO guarded_dir_job_events VALUES
 ('active','assigned','{}'), ('awaiting-retirement','assigned','{}'), ('awaiting-retirement','completed','{}')`); err != nil {
			return err
		}
		return sqliteAudit(tx, dirStartClaimAudit, "awaiting-start", store.now())
	}); err != nil {
		t.Fatal(err)
	}
	assert := func(want HostRunnerStates) {
		t.Helper()
		state, err := store.ReadSnapshot(ctx)
		if err != nil || state.Allocated.Global.Runners != int64(len(keys)) {
			t.Fatalf("ledger state changed: %+v %v", state.Allocated, err)
		}
		for _, r := range state.Reservations {
			if r.State != "creating" {
				t.Fatalf("projection rewrote %s as %s", r.Request.Key, r.State)
			}
		}
		if err := store.readTransaction(ctx, func(tx *sql.Tx) error {
			states, err := readGuardedDirRunnerStates(tx)
			if err != nil {
				return err
			}
			if got := hostRunnerStates(state, nil, states)["a"]; got != want {
				return fmt.Errorf("host runner state was %+v, want %+v", got, want)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	assert(HostRunnerStates{Active: 1, Provisioning: 1, Held: 2})
	if err := store.transaction(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO guarded_dir_job_events VALUES('active','conflict','{}')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	assert(HostRunnerStates{Provisioning: 1, Held: 3})
}
