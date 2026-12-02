//go:build linux

package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/neutralcapture"
)

const (
	neutralFixtureBoot        = "77777777-7777-4777-8777-777777777777"
	neutralFixtureCgroupInode = 919
)

func exerciseNeutralLaunchRecord(t *testing.T, s *SQLiteStore, b NativeRunnerBinding, start NativeOperationClaim, owner *tls.ConnectionState) {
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
	if err := s.consumeNeutralCapture(ctx, owner, b.PermitID, []byte(`{"points":[1,2]}`)); !errors.Is(err, errNeutralPermit) {
		t.Fatal("consume before STOP", err)
	}
}

func exerciseNeutralConsume(t *testing.T, f nativeFixture, permit string, stop NativeRetirementClaim, operation string) {
	t.Helper()
	ctx := context.Background()
	s := f.store
	var want neutralCaptureExpectation
	if err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var lookupErr error
		want, _, lookupErr = neutralExpected(tx, permit)
		return lookupErr
	}); err != nil {
		t.Fatal("prepare canonical fixture", err)
	}
	if want.Stop != stop || want.Settlement.Record.OperationID != operation || want.Launch.Facts.BootID != neutralFixtureBoot ||
		want.Launch.Facts.StartTicks != 19 || want.Launch.Facts.CgroupDevice != 0 || want.Launch.Facts.CgroupInode != neutralFixtureCgroupInode ||
		want.ParentClaimID == "" || want.StockPoolID != profilePool || want.Launch.Facts.RunnerAgentID != 17 ||
		want.OwnerClientLeaf != f.owner.leaf {
		t.Fatal("wrong projection of original fixture")
	}
	// Build the test submission independently from the adapter's projection.
	// The server will compare against transactionally persisted facts.
	launch := want.Launch.RecordedAt
	tick := stop.ClaimedAt.Sub(launch) / 8
	if tick <= 0 {
		t.Fatal("fixture lacks distinct launch and STOP times")
	}
	when := func(i time.Duration) string { return launch.Add(i * tick).UTC().Format(time.RFC3339Nano) }
	cpuA, cpuB := uint64(100), uint64(200)
	request := neutralcapture.Request{
		Version: neutralcapture.Version, StartedAt: when(1), SealedAt: when(6),
		Scope: neutralcapture.Scope{
			PermitID: permit, ParentClaimID: want.ParentClaimID, EnvelopeDigest: want.EnvelopeDigest,
			DomainID: f.binding.Spec.DomainID, PolicyDigest: f.binding.Spec.PolicyDigest,
			ReconciliationEpoch: want.Envelope.ReconciliationEpoch, DomainBindingSequence: f.binding.Sequence,
			ResourceID: want.Launch.Facts.ResourceID, BootID: neutralFixtureBoot, InitStartTicks: 19,
			ManifestDigest: want.Launch.Facts.ManifestSHA256, StockSourceIdentity: want.StockSourceIdentity,
			StockPoolID: profilePool, StockInstanceID: want.StockInstanceID, RunnerAgentID: 17,
			StopClaimID: stop.ID, StopIntentDigest: stop.IntentDigest, StopOperationID: operation,
		},
		Points: []neutralcapture.Point{
			{Device: 0, Inode: neutralFixtureCgroupInode, Before: when(2), After: when(3), CPU: &cpuA},
			{Device: 0, Inode: neutralFixtureCgroupInode, Before: when(4), After: when(5), CPU: &cpuB},
		},
	}
	marshal := func(r neutralcapture.Request) []byte {
		t.Helper()
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	body := marshal(request)
	asTime := func(v string) time.Time {
		tm, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	seal := NeutralCapturePreviewSeal{
		Launch: want.Launch.Facts, StartedAt: asTime(request.StartedAt), SealedAt: asTime(request.SealedAt),
		StopClaimID: stop.ID, StopIntentDigest: stop.IntentDigest, StopOperationID: operation,
	}
	for _, p := range request.Points {
		seal.Snapshot.Points = append(seal.Snapshot.Points, jobcounters.Point{
			Before: asTime(p.Before), After: asTime(p.After), CgroupDev: p.Device, CgroupIno: p.Inode,
			CPUNanos: p.CPU, MemoryBytes: p.RAM,
		})
	}
	mapped, err := marshalNeutralPreviewSeal(want, seal)
	if err != nil || !bytes.Equal(body, mapped) {
		t.Fatal("typed seal canonical bytes differ", err)
	}
	wrong := seal
	wrong.StopOperationID = "wrong"
	if s.StageNeutralCapturePreview(ctx, &f.ownerState, permit, wrong) == nil {
		t.Fatal("wrong terminal operation was accepted")
	}
	noChain := f.ownerState
	noChain.VerifiedChains = nil
	nilLeaf := f.ownerState
	nilLeaf.PeerCertificates = []*x509.Certificate{nil}
	for _, state := range []*tls.ConnectionState{nil, &noChain, &nilLeaf, &f.controllerState} {
		if err := s.consumeNeutralCapture(ctx, state, permit, body); !errors.Is(err, errNeutralPermit) {
			t.Fatal("non-enrolled TLS peer consumed the permit", err)
		}
	}
	if err := s.consumeNeutralCapture(ctx, &f.ownerState, strings.Repeat("7", 32), body); !errors.Is(err, errNeutralPermit) {
		t.Fatal("TLS owner manufactured missing pre-record", err)
	}
	for _, bad := range [][]byte{nil, []byte(`{"points":[1, 2]}`), []byte(`[1,2]`),
		bytes.Repeat([]byte("x"), neutralCaptureMaxBody+1), bytes.Replace(body, []byte(`"points":`), []byte(`"job_id":1,"points":`), 1)} {
		if err := s.consumeNeutralCapture(ctx, &f.ownerState, permit, bad); !errors.Is(err, errNeutralPermit) {
			t.Fatal("noncanonical payload accepted", err)
		}
	}
	for _, change := range []func(*neutralcapture.Request){
		func(r *neutralcapture.Request) { r.Scope.PermitID = strings.Repeat("7", 32) },
		func(r *neutralcapture.Request) { r.Scope.ParentClaimID = r.Scope.EnvelopeDigest },
		func(r *neutralcapture.Request) { r.Scope.PolicyDigest = r.Scope.EnvelopeDigest },
		func(r *neutralcapture.Request) { r.Scope.DomainBindingSequence++ },
		func(r *neutralcapture.Request) { r.Scope.ReconciliationEpoch++ },
		func(r *neutralcapture.Request) { r.Scope.BootID = r.Scope.ResourceID },
		func(r *neutralcapture.Request) { r.Scope.InitStartTicks++ },
		func(r *neutralcapture.Request) { r.Scope.ManifestDigest = r.Scope.EnvelopeDigest },
		func(r *neutralcapture.Request) { r.Scope.StockSourceIdentity = r.Scope.EnvelopeDigest },
		func(r *neutralcapture.Request) { r.Scope.StockPoolID = r.Scope.BootID },
		func(r *neutralcapture.Request) { r.Scope.StockInstanceID = r.Scope.BootID },
		func(r *neutralcapture.Request) { r.Scope.RunnerAgentID++ },
		func(r *neutralcapture.Request) { r.Scope.StopClaimID = r.Scope.ParentClaimID },
		func(r *neutralcapture.Request) { r.Scope.StopIntentDigest = r.Scope.ParentClaimID },
		func(r *neutralcapture.Request) { r.Scope.StopOperationID = r.Scope.BootID },
		func(r *neutralcapture.Request) { r.Points[0].Device++ },
		func(r *neutralcapture.Request) { r.Points[1].Inode++ },
		func(r *neutralcapture.Request) {
			r.StartedAt = launch.Add(-time.Nanosecond).UTC().Format(time.RFC3339Nano)
		},
		func(r *neutralcapture.Request) { r.SealedAt = stop.ClaimedAt.UTC().Format(time.RFC3339Nano) },
	} {
		bad := request
		bad.Points = append([]neutralcapture.Point(nil), request.Points...)
		change(&bad)
		if err := s.consumeNeutralCapture(ctx, &f.ownerState, permit, marshal(bad)); !errors.Is(err, errNeutralPermit) {
			t.Fatal("caller altered original scope, clock or cgroup", err)
		}
	}
	// Interrupt AFTER recording the audit event but BEFORE the slot/bytes
	// insert; rollback must leave neither artifact behind.
	if _, err := s.db.Exec("CREATE TRIGGER neutral_insert_fail BEFORE INSERT ON native_neutral_consumptions BEGIN SELECT RAISE(ABORT,'fixture failure'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.consumeNeutralCapture(ctx, &f.ownerState, permit, body); err == nil {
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
		go func() { defer wg.Done(); results <- s.StageNeutralCapturePreview(ctx, &f.ownerState, permit, seal) }()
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
	if err := reopened.consumeNeutralCapture(ctx, &f.ownerState, permit, body); !errors.Is(err, errNeutralPermit) {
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
