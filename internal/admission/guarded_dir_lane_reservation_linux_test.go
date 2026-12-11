//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// openDirLaneReservationStore builds a minimal activated active-writer store
// for the lane reservation tests, reusing the package activation helpers.
func openDirLaneReservationStore(t *testing.T) (*SQLiteStore, Tier1WriterEnvelope) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const pool = "11111111-1111-4111-8111-111111111111"
	ledger, identity := filepath.Join(dir, "lane.db"), filepath.Join(dir, "lane.id")
	if err := InitializeActiveTier1SQLite(ctx, ledger, identity, tier1ActiveTestConfig(pool, pool)); err != nil {
		t.Fatal(err)
	}
	initial, err := OpenActiveTier1UnactivatedSQLite(ctx, ledger, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer initial.Close()
	spec := Tier1ActivationSpec{
		Version: Tier1ActiveActivationVersion, LineageID: tier1ReadLineageFile(t, identity), ControllerID: "lane-fixture",
		WriterAuthorityID: strings.Repeat("1", 64), GatewayClientLeaf: strings.Repeat("2", 64),
		AllocatorClientLeaf: strings.Repeat("3", 64), OperatorClientLeaf: strings.Repeat("4", 64),
		QualificationID: strings.Repeat("5", 64),
		Owners: []Tier1OwnerIdentityPin{{
			Host: "host-a", DomainBindingSequence: 1, DomainID: strings.Repeat("6", 64), PolicyDigest: strings.Repeat("7", 64),
			OwnerClientLeaf: strings.Repeat("8", 64), OwnerServerLeaf: strings.Repeat("9", 64),
		}},
		Scopes: []Tier1ScopePin{{
			GroupID: "88888888-8888-4888-8888-888888888888", RepositoryID: "fixture-repository", PoolID: pool, Host: "host-a",
			Authority: StockProviderAuthority{Controller: "lane-fixture", PoolID: pool, ProviderName: "fixture-provider", ClientFingerprint: strings.Repeat("a", 64)},
		}},
	}
	raw, hash, err := canonicalTier1ActivationPayload(spec)
	if err != nil || ValidateTier1ActivationSpec(spec) != nil {
		t.Fatalf("invalid test activation: %v", err)
	}
	if err := initial.transaction(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC()
		seq, err := nativeAuditSequence(tx, tier1ActiveActivationAudit, spec.QualificationID, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO tier1_active_activations VALUES(1,?,?,?,?,?,?,?)`,
			spec.LineageID, spec.WriterAuthorityID, spec.ControllerID, spec.QualificationID, raw, hash, seq); err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO tier1_writer_authority VALUES(1,1,?,'active',0,?,?)`,
			spec.WriterAuthorityID, seq, now.Format(time.RFC3339Nano))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s, err := OpenActiveTier1WriterSQLite(ctx, ledger, identity, spec.WriterAuthorityID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	_, auth, err := s.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	base := Tier1WriterEnvelope{Generation: auth.Generation, Role: Tier1RoleOwner,
		CallerFingerprint: spec.Owners[0].OwnerClientLeaf, RequestDigest: strings.Repeat("b", 64)}
	envOp := func(op string) Tier1WriterEnvelope {
		base.OperationID = op
		return base
	}
	return s, envOp(strings.Repeat("c", 64))
}

func laneReservationFixture(laneID string, epoch uint64, repo, workflow int64) DirLaneReservation {
	return DirLaneReservation{
		LaneID: laneID, Controller: "lane-fixture", GroupID: "88888888-8888-4888-8888-888888888888",
		Host: "host-a", Epoch: epoch, RepositoryNumericID: repo,
		WorkflowDefinitionID: workflow, WorkflowJobID: int64(7000 + epoch),
	}
}

func TestDirLaneReservationAtomicClaimAndRecovery(t *testing.T) {
	ctx := context.Background()
	s, env := openDirLaneReservationStore(t)
	h := func(c byte) string { return strings.Repeat(string(c), 64) }

	a := laneReservationFixture(h('a'), 1, 101, 9001)
	got, replay, _, err := s.ReserveDirLane(ctx, env, a)
	if err != nil || replay || got.State != "reserved" {
		t.Fatalf("reserve A = %+v replay=%v err=%v", got, replay, err)
	}

	// A second lane for the same group loses atomically.
	b := laneReservationFixture(h('b'), 1, 102, 9001)
	envB := env
	envB.OperationID = h('d')
	envB.RequestDigest = h('e')
	if _, _, _, err := s.ReserveDirLane(ctx, envB, b); !errors.Is(err, ErrDirLaneCapacityHeld) {
		t.Fatalf("reserve B err = %v, want capacity held", err)
	}

	// Lost ACK: A re-reserves with the same lane identity and recovers the
	// original row (operation-id replay returns it without a second claim).
	got2, replay2, _, err := s.ReserveDirLane(ctx, env, a)
	if err != nil || got2.LaneID != got.LaneID || got2.State != "reserved" {
		t.Fatalf("A retry = %+v replay=%v err=%v", got2, replay2, err)
	}
	rows, err := s.ReadDirLaneReservations(ctx, a.GroupID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("active reservations = %d err=%v, want exactly 1", len(rows), err)
	}

	// Stale ownership: the same lane id bound to different work refuses when
	// presented as a new operation (a plain retry replays the original).
	stale := a
	stale.RepositoryNumericID = 999
	staleEnv := env
	staleEnv.OperationID = strings.Repeat("d", 64)
	staleEnv.RequestDigest = strings.Repeat("e", 64)
	if _, _, _, err := s.ReserveDirLane(ctx, staleEnv, stale); !errors.Is(err, ErrGuardedDirLifecycle) {
		t.Fatalf("stale ownership err = %v, want lifecycle refusal", err)
	}

	// Transfer: consuming A's reservation in a grant-shaped transaction
	// hands the slot to the placement charge. From here the charge occupies
	// the slot until its verified release, so the consumed row can never be
	// released through the reservation path.
	if err := s.transaction(ctx, func(tx *sql.Tx) error { return consumeDirLaneReservation(tx, a.GroupID, a.Host) }); err != nil {
		t.Fatal(err)
	}
	releaseEnv := env
	releaseEnv.OperationID = strings.Repeat("f", 64)
	if _, _, err := s.ReleaseDirLane(ctx, releaseEnv, a.LaneID); !errors.Is(err, ErrGuardedDirLifecycle) {
		t.Fatalf("release of consumed err = %v, want lifecycle refusal", err)
	}
	// Releasing a lane that never reserved is an idempotent success (lost ACK
	// on release), and frees nothing.
	if _, _, err := s.ReleaseDirLane(ctx, releaseEnv, b.LaneID); err != nil {
		t.Fatalf("release of unknown lane err = %v", err)
	}
	rows, _ = s.ReadDirLaneReservations(ctx, a.GroupID)
	if len(rows) != 1 || rows[0].State != "consumed" {
		t.Fatalf("reservations after unknown release = %+v", rows)
	}

	// The reservation slot itself transfers without double-counting: the
	// consumed row no longer counts as an active reservation, so the next
	// lane's claim is admitted while the group slot stays occupied exactly
	// once overall (charge in flight). The new owner's release frees exactly
	// its own claim afterwards.
	c := laneReservationFixture(h('c'), 1, 101, 9001)
	envC := env
	envC.OperationID = h('5')
	envC.RequestDigest = h('6')
	gotC, _, _, err := s.ReserveDirLane(ctx, envC, c)
	if err != nil || gotC.State != "reserved" {
		t.Fatalf("reserve C after transfer = %+v err=%v, want reserved", gotC, err)
	}
	rows, _ = s.ReadDirLaneReservations(ctx, a.GroupID)
	if len(rows) != 2 || rows[0].State != "consumed" || rows[1].State != "reserved" {
		t.Fatalf("reservations after transfer = %+v, want consumed then reserved", rows)
	}
	releaseEnvC := env
	releaseEnvC.OperationID = strings.Repeat("9", 64)
	releaseEnvC.RequestDigest = strings.Repeat("7", 64)
	if _, _, err := s.ReleaseDirLane(ctx, releaseEnvC, c.LaneID); err != nil {
		t.Fatalf("owner release of C err = %v", err)
	}
	rows, _ = s.ReadDirLaneReservations(ctx, a.GroupID)
	if len(rows) != 2 || rows[1].State != "released" {
		t.Fatalf("reservations after owner release = %+v", rows)
	}
}

// TestDirLaneReservationReleaseFreesExactlyOnce proves the release half of
// the lifecycle on a dedicated group: owner release frees, retry is
// idempotent, and a different lane cannot release someone else's claim.
func TestDirLaneReservationReleaseFreesExactlyOnce(t *testing.T) {
	ctx := context.Background()
	s, env := openDirLaneReservationStore(t)
	h := func(c byte) string { return strings.Repeat(string(c), 64) }

	a := laneReservationFixture(h('a'), 1, 101, 9001)
	a.GroupID = "99999999-9999-4999-8999-999999999999"
	if _, _, _, err := s.ReserveDirLane(ctx, env, a); err != nil {
		t.Fatal(err)
	}
	releaseEnv := env
	releaseEnv.OperationID = strings.Repeat("f", 64)
	if _, _, err := s.ReleaseDirLane(ctx, releaseEnv, a.LaneID); err != nil {
		t.Fatalf("owner release err = %v", err)
	}
	// Retry after the lost acknowledgement replays the committed release.
	if replay, _, err := s.ReleaseDirLane(ctx, releaseEnv, a.LaneID); err != nil || !replay {
		t.Fatalf("release retry replay = %v err=%v, want replayed success", replay, err)
	}
	// A NEW release operation after completion refuses (nothing reserved).
	releaseEnv.OperationID = strings.Repeat("e", 64)
	releaseEnv.RequestDigest = strings.Repeat("d", 64)
	if _, _, err := s.ReleaseDirLane(ctx, releaseEnv, a.LaneID); !errors.Is(err, ErrGuardedDirLifecycle) {
		t.Fatalf("new release after completion err = %v, want lifecycle refusal", err)
	}
	// The freed slot admits a different lane.
	b := a
	b.LaneID = h('b')
	b.Epoch = 2
	if _, _, _, err := s.ReserveDirLane(ctx, env, b); err != nil {
		t.Fatalf("reserve after verified release err = %v", err)
	}
}

// TestDirLaneReservationConcurrentClaim hammers the claim from parallel
// callers sharing one ledger: exactly one lane wins the group slot.
func TestDirLaneReservationConcurrentClaim(t *testing.T) {
	ctx := context.Background()
	s, env := openDirLaneReservationStore(t)
	const lanes = 8
	winners := make(chan string, lanes)
	errs := make(chan error, lanes)
	for i := 0; i < lanes; i++ {
		go func(i int) {
			lane := DirLaneReservation{
				LaneID: fmt.Sprintf("a1b2%060x", i+1), Controller: "lane-fixture",
				GroupID: "88888888-8888-4888-8888-888888888888", Host: "host-a",
				Epoch: 1, RepositoryNumericID: int64(101 + i), WorkflowDefinitionID: 9001, WorkflowJobID: int64(7000 + i),
			}
			// Each contender presents its own deterministic operation id, as a
			// real provisioner does; contention resolves on the unique index.
			callEnv := env
			callEnv.OperationID = lane.LaneID
			if _, replay, _, err := s.ReserveDirLane(ctx, callEnv, lane); err == nil && !replay {
				winners <- lane.LaneID
			} else if errors.Is(err, ErrDirLaneCapacityHeld) || (err == nil && replay) {
				errs <- nil
			} else {
				errs <- err
			}
		}(i)
	}
	won := 0
	for i := 0; i < lanes; i++ {
		select {
		case <-winners:
			won++
		case err := <-errs:
			if err != nil {
				t.Fatalf("unexpected reserve error: %v", err)
			}
		}
	}
	if won != 1 {
		t.Fatalf("concurrent winners = %d, want exactly 1", won)
	}
	rows, err := s.ReadDirLaneReservations(ctx, "88888888-8888-4888-8888-888888888888")
	if err != nil || len(rows) != 1 {
		t.Fatalf("active reservations = %d err=%v, want 1", len(rows), err)
	}
}
