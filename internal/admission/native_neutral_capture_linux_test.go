//go:build linux

package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
)

const (
	neutralFixtureBoot        = "77777777-7777-4777-8777-777777777777"
	neutralFixtureCgroupInode = 919
)

func exerciseNeutralLaunchRecord(t *testing.T, s *SQLiteStore, b NativeRunnerBinding, start NativeOperationClaim, owner NativeOwnerAuthority) {
	t.Helper()
	ctx := context.Background()
	var launchHash string
	if err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		r, err := nativeBootstrapReceipt(tx, b.PermitID)
		launchHash = r.Record.LaunchSHA256
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now := s.now().UTC()
	facts := nativeapi.ProtectedLaunchFacts{ResourceID: b.ResourceID, ManifestSHA256: launchHash, RunnerAgentID: b.Runner.RunnerID,
		DomainID: b.DomainID, PolicyDigest: b.PolicyDigest, NativeName: b.Instance.Name, BootID: neutralFixtureBoot, StartTicks: 19,
		CgroupDevice: 0, CgroupInode: neutralFixtureCgroupInode, IntentAt: start.ClaimedAt, ReadAt: now}
	reg := &counterRegistrationState{ctx: ctx, store: s, permit: b.PermitID, resource: b.ResourceID, runner: b.Runner.RunnerID,
		row: b.Instance.ID, pool: b.Instance.Pool, stockSource: b.StockSourceIdentity}
	// This manufactures only a package-private storage fixture. The existing
	// nativeapi tests cover actual descriptor reads; this is not live evidence.
	launch := func(f nativeapi.ProtectedLaunchFacts) NativeCounterLaunch {
		return NativeCounterLaunch{registration: reg, read: func() (nativeapi.ProtectedLaunchFacts, bool) { return f, true }}
	}
	if err := s.recordNeutralLaunch(ctx, NativeCounterLaunch{}); !errors.Is(err, errNeutralPermit) {
		t.Fatal("empty provenance accepted", err)
	}
	changed := facts
	changed.ResourceID = "88888888-8888-4888-8888-888888888888"
	if err := s.recordNeutralLaunch(ctx, launch(changed)); !errors.Is(err, errNeutralPermit) {
		t.Fatal("replacement resource accepted", err)
	}
	changed = facts
	changed.CgroupInode = 0
	if err := s.recordNeutralLaunch(ctx, launch(changed)); !errors.Is(err, errNeutralPermit) {
		t.Fatal("missing original cgroup inode accepted", err)
	}
	if err := s.recordNeutralLaunch(ctx, launch(facts)); err != nil {
		t.Fatal("original storage fixture", err)
	}
	changed = facts
	changed.BootID = "88888888-8888-4888-8888-888888888888"
	if err := s.recordNeutralLaunch(ctx, launch(changed)); !errors.Is(err, errNeutralPermit) {
		t.Fatal("original epoch overwritten", err)
	}
	called := false
	if err := s.consumeNeutralCapture(ctx, owner, b.PermitID, []byte(`{"points":[1,2]}`), func(neutralCaptureExpectation, []byte, time.Time) error { called = true; return nil }); err == nil || called {
		t.Fatal("consume before STOP", err)
	}
}

func exerciseNeutralConsume(t *testing.T, f nativeFixture, permit string, stop NativeRetirementClaim, operation string) {
	t.Helper()
	ctx := context.Background()
	s := f.store
	body := []byte(`{"points":[100,200]}`)
	valid := func(want neutralCaptureExpectation, payload []byte, now time.Time) error {
		if want.Stop != stop || want.Settlement.Record.OperationID != operation || want.Launch.Facts.BootID != neutralFixtureBoot ||
			want.Launch.Facts.StartTicks != 19 || want.Launch.Facts.CgroupDevice != 0 || want.Launch.Facts.CgroupInode != neutralFixtureCgroupInode ||
			want.ParentClaimID == "" || want.StockPoolID != profilePool ||
			want.Launch.Facts.RunnerAgentID != 17 || want.OwnerClientLeaf != f.owner.leaf || string(payload) != string(body) ||
			now.Before(want.Settlement.ObservedAt) {
			return errors.New("payload and independent expected scope differ")
		}
		return nil
	}
	if err := s.consumeNeutralCapture(ctx, f.controller, permit, body, valid); !errors.Is(err, errNeutralPermit) {
		t.Fatal("wrong leaf", err)
	}
	if err := s.consumeNeutralCapture(ctx, f.owner, permit+"-other", body, valid); !errors.Is(err, errNeutralPermit) {
		t.Fatal("no original launch pre-record", err)
	}
	if err := s.consumeNeutralCapture(ctx, f.owner, permit, []byte(`{"points":[300,400]}`), valid); !errors.Is(err, errNeutralPermit) {
		t.Fatal("validator rejection consumed slot", err)
	}
	// Reject malformed/oversized input before asking the adapter to approve it.
	for _, bad := range [][]byte{nil, []byte(`{"points":[1, 2]}`), []byte(`[1,2]`), bytes.Repeat([]byte("x"), neutralCaptureMaxBody+1)} {
		if err := s.consumeNeutralCapture(ctx, f.owner, permit, bad, func(neutralCaptureExpectation, []byte, time.Time) error {
			t.Fatal("invalid payload reached verifier")
			return nil
		}); !errors.Is(err, errNeutralPermit) {
			t.Fatal("invalid body accepted", err)
		}
	}
	if err := s.consumeNeutralCapture(ctx, f.owner, permit, body, func(w neutralCaptureExpectation, p []byte, now time.Time) error {
		if err := valid(w, p, now); err != nil {
			return err
		}
		p[0] = '['
		return nil
	}); !errors.Is(err, errNeutralPermit) || body[0] != '{' {
		t.Fatal("validator mutation escaped", err)
	}
	// Interrupt AFTER recording the audit event but BEFORE the slot/bytes
	// insert; rollback must leave neither artifact behind.
	if _, err := s.db.Exec("CREATE TRIGGER neutral_insert_fail BEFORE INSERT ON native_neutral_consumptions BEGIN SELECT RAISE(ABORT,'fixture failure'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.consumeNeutralCapture(ctx, f.owner, permit, body, valid); err == nil {
		t.Fatal("failed transaction consumed slot")
	}
	if _, err := s.db.Exec("DROP TRIGGER neutral_insert_fail"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.readPendingNeutralCapture(ctx, permit); !errors.Is(err, sql.ErrNoRows) || got.Payload != nil || got.Digest != "" {
		t.Fatal("aborted transaction left bytes or audit", got, err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); results <- s.consumeNeutralCapture(ctx, f.owner, permit, body, valid) }()
	}
	wg.Wait()
	close(results)
	accepted := 0
	for err := range results {
		if err == nil {
			accepted++
		} else if !errors.Is(err, errNeutralPermit) {
			t.Fatal(err)
		}
	}
	if accepted != 1 {
		t.Fatalf("committed %d times", accepted)
	}
	var userVer, seq int
	var dbName, dbPath string
	if err := s.db.QueryRow("PRAGMA database_list").Scan(&seq, &dbName, &dbPath); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenSQLite(dbPath, Config{})
	if err != nil {
		t.Fatal("reopen did not validate the actual persisted ledger", err)
	}
	defer reopened.Close()
	if err := reopened.db.QueryRow("PRAGMA user_version").Scan(&userVer); err != nil || userVer != sqliteCurrentVersion {
		t.Fatal("schema mismatch", userVer, err)
	}
	if err := reopened.consumeNeutralCapture(ctx, f.owner, permit, body, valid); !errors.Is(err, errNeutralPermit) {
		t.Fatal("replay reached reopened ledger", err)
	}
	// Simulate a lost handoff acknowledgement: exact replay is denied, yet a
	// fresh reader can recover the bytes committed with the durable receipt.
	digest := sha256.Sum256(body)
	wantDigest := hex.EncodeToString(digest[:])
	got, err := reopened.readPendingNeutralCapture(ctx, permit)
	if err != nil || !bytes.Equal(got.Payload, body) || got.Digest != wantDigest {
		t.Fatal("committed payload could not be recovered after lost ACK and reopen", got, err)
	}
	got.Payload[0] = '['
	again, err := reopened.readPendingNeutralCapture(ctx, permit)
	if err != nil || !bytes.Equal(again.Payload, body) || again.Digest != wantDigest {
		t.Fatal("caller-mutated bytes affected subsequent read", again, err)
	}
	rollback := errors.New("discard destructive fixture")
	if err := reopened.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec("DROP TRIGGER native_neutral_consume_immutable"); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE native_neutral_consumptions SET payload=? WHERE permit_id=?", []byte(`{"points":[800,900]}`), permit); err != nil {
			return err
		}
		if got, err := neutralCaptureRead(tx, permit); !errors.Is(err, errNeutralPermit) || got.Payload != nil {
			return errors.New("tampered bytes escaped receipt verification")
		}
		if err := checkNeutralCaptureRows(tx); !errors.Is(err, errNeutralPermit) {
			return errors.New("startup check missed tampered bytes")
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal("fixture tamper rollback", err)
	}
	if err := reopened.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec("DROP TRIGGER native_neutral_consume_permanent; DELETE FROM native_neutral_consumptions"); err != nil {
			return err
		}
		if err := checkNeutralCaptureRows(tx); !errors.Is(err, errNeutralPermit) {
			return errors.New("discarded consumed row was not detected")
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal("fixture rollback", err)
	}
	if err := reopened.checkNeutralCaptures(ctx); err != nil {
		t.Fatal("rolled-back destructive fixture changed durable custody", err)
	}
}

func TestNeutralPermitV32MigrationDoesNotInferProvenance(t *testing.T) {
	s := placementFixture(t)
	var seq int
	var name, path string
	if err := s.db.QueryRow("PRAGMA database_list").Scan(&seq, &name, &path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("DROP TABLE native_neutral_consumptions; DROP TABLE native_neutral_launches; PRAGMA user_version=32"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := OpenSQLite(path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	for _, q := range []string{"SELECT count(*) FROM native_neutral_launches", "SELECT count(*) FROM native_neutral_consumptions"} {
		var got int
		if err := next.db.QueryRow(q).Scan(&got); err != nil || got != 0 {
			t.Fatal("migration inferred source or consumption", got, err)
		}
	}
}
