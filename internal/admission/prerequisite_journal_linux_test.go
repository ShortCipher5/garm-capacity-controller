//go:build linux

package admission

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func preHex(ch string) string { return strings.Repeat(ch, 64) }

func TestPrerequisiteJournalPersistsApprovalAndImmutableTerminalAcrossRestart(t *testing.T) {
	s := detectFixture(t)
	ctx := t.Context()
	if installed, err := s.PrerequisiteJournalInstalled(ctx); err != nil || installed {
		t.Fatalf("default startup installed journal: %v %t", err, installed)
	}
	approv := []byte("{ \"worker\": \"exact signing input\" }\n")
	if _, created, err := s.BeginPrerequisiteAttempt(ctx, "target", preHex("a"), preHex("1"), approv); !errors.Is(err, ErrPrerequisiteJournalUnavailable) || created {
		t.Fatalf("missing schema inserted an attempt: %v", err)
	}
	if err := s.InitializePrerequisiteJournal(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.InitializePrerequisiteJournal(ctx); err != nil {
		t.Fatal(err)
	}
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != sqliteCurrentVersion {
		t.Fatalf("feature changed ledger schema version: %d %v", version, err)
	}
	a, created, err := s.BeginPrerequisiteAttempt(ctx, "target", preHex("a"), preHex("1"), approv)
	if err != nil || !created || a.Status != PrerequisitePending || !bytes.Equal(a.Approval, approv) {
		t.Fatalf("new exact approval: %+v %v", a, err)
	}
	// Restart the process-level store handle. A lost response is indistinguishable
	// from a possible dispatch, but persisted bytes can drive terminal recovery.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenSQLite(s.path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	before, err := reopened.PendingPrerequisiteAttempt(ctx, "target", preHex("a"))
	if err != nil || before.Ref != a.Ref || !bytes.Equal(before.Approval, approv) {
		t.Fatalf("lost exact approval across restart: %+v %v", before, err)
	}
	replay, created, err := reopened.BeginPrerequisiteAttempt(ctx, "target", preHex("a"), preHex("1"), approv)
	if err != nil || created || replay.Ref != a.Ref {
		t.Fatalf("exact replay redispatch: %v %t", err, created)
	}
	replay.Approval[0] = '['
	saved, err := reopened.LookupPrerequisiteAttempt(ctx, a.Ref)
	if err != nil || !bytes.Equal(saved.Approval, approv) {
		t.Fatalf("returned mutable slice changed storage: %+v %v", saved, err)
	}
	for _, pair := range [][2]string{{"alias", preHex("a")}, {"target", preHex("b")}, {"target", preHex("a")}} {
		if _, created, err := reopened.BeginPrerequisiteAttempt(ctx, pair[0], pair[1], preHex("2"), []byte(`{"new":true}`)); !errors.Is(err, ErrPrerequisiteAmbiguous) || created {
			t.Fatalf("alias/new binding bypassed pending: %q %v", pair, err)
		}
	}
	if _, err := reopened.PendingPrerequisiteAttempt(ctx, "target", preHex("b")); !errors.Is(err, ErrPrerequisiteAmbiguous) {
		t.Fatalf("pin drift hid in-flight effect: %v", err)
	}
	if _, err := reopened.LatestPrerequisiteAttempt(ctx, "target", preHex("b")); !errors.Is(err, ErrPrerequisiteAmbiguous) {
		t.Fatalf("latest pin drift hid in-flight effect: %v", err)
	}
	if _, _, err := reopened.BeginPrerequisiteAttempt(ctx, "target", preHex("a"), preHex("1"), []byte(`{"other":true}`)); !errors.Is(err, ErrPrerequisiteConflict) {
		t.Fatalf("attempt ID reused with changed signed bytes: %v", err)
	}
	wrong := a.Ref
	wrong.TargetBinding = preHex("b")
	result := []byte("{\"terminal\":\"exact proof\"}\n")
	if _, err := reopened.FinishPrerequisiteAttempt(ctx, wrong, PrerequisiteVerifiedApplied, result); !errors.Is(err, ErrPrerequisiteConflict) {
		t.Fatalf("wrong pin terminal released hold: %v", err)
	}
	if _, err := reopened.FinishPrerequisiteAttempt(ctx, a.Ref, "unknown", result); !errors.Is(err, ErrDenied) {
		t.Fatalf("unknown outcome released hold: %v", err)
	}
	terminal, err := reopened.FinishPrerequisiteAttempt(ctx, a.Ref, PrerequisiteVerifiedApplied, result)
	if err != nil || terminal.Status != PrerequisiteVerifiedApplied || !bytes.Equal(terminal.VerifiedResult, result) || terminal.ResolvedAt.Before(terminal.CreatedAt) {
		t.Fatalf("verified terminal not recovered: %+v %v", terminal, err)
	}
	again, err := reopened.FinishPrerequisiteAttempt(ctx, a.Ref, PrerequisiteVerifiedApplied, result)
	if err != nil || !again.ResolvedAt.Equal(terminal.ResolvedAt) {
		t.Fatalf("exact terminal replay changed record: %+v %v", again, err)
	}
	if _, err := reopened.FinishPrerequisiteAttempt(ctx, a.Ref, PrerequisiteVerifiedNoEffect, result); !errors.Is(err, ErrPrerequisiteConflict) {
		t.Fatalf("alternate terminal outcome replaced history: %v", err)
	}
	if _, err := reopened.FinishPrerequisiteAttempt(ctx, a.Ref, PrerequisiteVerifiedApplied, []byte(`{"changed":true}`)); !errors.Is(err, ErrPrerequisiteConflict) {
		t.Fatalf("changed evidence replaced history: %v", err)
	}
	if _, err := reopened.PendingPrerequisiteAttempt(ctx, "target", preHex("a")); !errors.Is(err, ErrPrerequisiteNotFound) {
		t.Fatalf("terminal did not release active hold: %v", err)
	}
	current, err := reopened.LatestPrerequisiteAttempt(ctx, "target", preHex("a"))
	if err != nil || current.Ref != a.Ref || current.Status != PrerequisiteVerifiedApplied {
		t.Fatalf("terminal latest: %+v %v", current, err)
	}
	if _, created, err := reopened.BeginPrerequisiteAttempt(ctx, "target", preHex("a"), preHex("1"), approv); err != nil || created {
		t.Fatalf("terminal replay reauthorized execution: %t %v", created, err)
	}
	if _, created, err := reopened.BeginPrerequisiteAttempt(ctx, "alias", preHex("a"), preHex("2"), approv); !errors.Is(err, ErrPrerequisiteConflict) || created {
		t.Fatalf("old signed bytes could authorize new attempt: %t %v", created, err)
	}
}

func TestPrerequisiteJournalConcurrentOnceAndLegacyApplyCrossFence(t *testing.T) {
	s := detectFixture(t)
	ctx := t.Context()
	if err := s.InitializePrerequisiteJournal(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.InitializeIncusSetup(ctx); err != nil {
		t.Fatal(err)
	}
	another, err := OpenSQLite(s.path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer another.Close()
	var inserted atomic.Int32
	var wg sync.WaitGroup
	for _, store := range []*SQLiteStore{s, another} {
		wg.Go(func() {
			_, created, err := store.BeginPrerequisiteAttempt(ctx, "one", preHex("a"), preHex("1"), []byte(`{"once":true}`))
			if err != nil {
				t.Errorf("parallel exact attempt: %v", err)
			}
			if created {
				inserted.Add(1)
			}
		})
	}
	wg.Wait()
	if n := inserted.Load(); n != 1 {
		t.Fatalf("authorized %d sends for one immutable approval", n)
	}
	// Exercise the exact adapter seam for the existing legacy writer: checking
	// outside this immediate transaction would recreate the cross-process race.
	legacyBegin := func(ctx context.Context, tx *sql.Tx) error {
		if err := CheckLegacyIncusSetupPrerequisiteHoldTx(ctx, tx); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO incus_setup_v1(target,digest,status) VALUES(?,?,'unknown')", "legacy-alias", preHex("c"))
		return err
	}
	if err := another.transaction(ctx, func(tx *sql.Tx) error { return legacyBegin(ctx, tx) }); !errors.Is(err, ErrPrerequisiteAmbiguous) {
		t.Fatalf("legacy alias bypassed possible effect: %v", err)
	}
	a, err := another.PendingPrerequisiteAttempt(ctx, "one", preHex("a"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := another.FinishPrerequisiteAttempt(ctx, a.Ref, PrerequisiteVerifiedNoEffect, []byte(`{"verified":true}`)); err != nil {
		t.Fatal(err)
	}
	// Compete with a new prerequisite from another store. Exactly one class may
	// durably own side effects without depending on process-local mutexes.
	var prepErr, legacyErr error
	wg.Go(func() {
		_, _, prepErr = s.BeginPrerequisiteAttempt(ctx, "another", preHex("b"), preHex("2"), []byte(`{"other":true}`))
	})
	wg.Go(func() {
		legacyErr = another.transaction(ctx, func(tx *sql.Tx) error { return legacyBegin(ctx, tx) })
	})
	wg.Wait()
	if !((prepErr == nil && errors.Is(legacyErr, ErrPrerequisiteAmbiguous)) ||
		(legacyErr == nil && errors.Is(prepErr, ErrPrerequisiteAmbiguous))) {
		t.Fatalf("cross-journal check allowed both or blocked both: prerequisite=%v legacy=%v", prepErr, legacyErr)
	}
}

func TestPrerequisiteJournalRefusesPartialSchemaAndAuditFailure(t *testing.T) {
	s := detectFixture(t)
	ctx := t.Context()
	if _, err := s.db.Exec("CREATE TABLE onboarding_prerequisite_attempts(id TEXT) STRICT"); err != nil {
		t.Fatal(err)
	}
	if err := s.InitializePrerequisiteJournal(ctx); !errors.Is(err, ErrPrerequisiteConflict) {
		t.Fatalf("lookalike adopted: %v", err)
	}
	if err := s.readTransaction(ctx, func(tx *sql.Tx) error { return CheckLegacyIncusSetupPrerequisiteHoldTx(ctx, tx) }); !errors.Is(err, ErrPrerequisiteConflict) {
		t.Fatalf("partial journal allowed legacy write: %v", err)
	}
	if _, err := s.db.Exec("DROP TABLE onboarding_prerequisite_attempts"); err != nil {
		t.Fatal(err)
	}
	if err := s.InitializePrerequisiteJournal(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER fail_prerequisite_audit BEFORE INSERT ON audit WHEN NEW.kind='onboarding_prerequisite_approval_committed' BEGIN SELECT RAISE(ABORT,'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if _, created, err := s.BeginPrerequisiteAttempt(ctx, "target", preHex("a"), preHex("1"), []byte(`{"wanted":true}`)); err == nil || created {
		t.Fatalf("audit commit failure authorized work: %t %v", created, err)
	}
	if _, err := s.LatestPrerequisiteAttempt(ctx, "target", preHex("a")); !errors.Is(err, ErrPrerequisiteNotFound) {
		t.Fatalf("rolled back attempt remained: %v", err)
	}
}
