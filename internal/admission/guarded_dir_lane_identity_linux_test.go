package admission

import (
	"database/sql"
	"errors"
	"testing"
)

func TestConcurrentActivationCannotReinterpretLegacyLanes(t *testing.T) {
	s, env := openDirLaneReservationStore(t)
	ctx := t.Context()
	act, _, err := s.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	act.Spec.ConcurrentDirPools = true
	if !errors.Is(ValidateTier1ActivationSpec(act.Spec), ErrTier1NotActivated) {
		t.Fatal("legacy domain acquired concurrent authority")
	}
	r := laneReservationFixture(env.OperationID, 1, 101, 9001)
	if _, _, _, err := s.ReserveDirLane(ctx, env, r); err != nil {
		t.Fatal(err)
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error { return initDirLaneReservations(tx, true) })
	if !errors.Is(err, ErrGuardedDirLifecycle) {
		t.Fatalf("incompatible live index: %v", err)
	}
	row, err := s.LookupDirLaneReservation(ctx, r.RequestKey)
	if err != nil || row.State != "reserved" || row.FrozenDiskMiB != 4096 {
		t.Fatalf("upgrade lost original: %+v %v", row, err)
	}
}

func TestConcurrentLaneIdentityBindsJournalAndWait(t *testing.T) {
	k := DirLaneIdentity{Controller: "controller", Host: "a", Pool: profilePool, GroupID: "group", Epoch: 3}
	r := DirLaneReservation{Controller: k.Controller, Host: k.Host, Pool: k.Pool, GroupID: k.GroupID, Epoch: k.Epoch,
		LaneID: k.Digest(), RequestKey: k.AllocationID(), RepositoryNumericID: 1, WorkflowJobID: 2}
	if !r.matchesConcurrentIdentity(false) || r.matchesConcurrentIdentity(true) {
		t.Fatal("allocation is not distinct from wait")
	}
	for _, change := range []func(*DirLaneReservation){
		func(r *DirLaneReservation) { r.Host = "b" }, func(r *DirLaneReservation) { r.Pool = "" }, func(r *DirLaneReservation) { r.Epoch++ },
		func(r *DirLaneReservation) { r.LaneID = r.RequestKey }, func(r *DirLaneReservation) { r.RequestKey = r.LaneID },
	} {
		other := r
		change(&other)
		if other.matchesConcurrentIdentity(false) {
			t.Fatalf("accepted altered identity: %+v", other)
		}
	}
	r.RequestKey = DirLaneWaitKey(r.RequestKey, r.RepositoryNumericID, r.WorkflowJobID)
	if !r.matchesConcurrentIdentity(true) || r.matchesConcurrentIdentity(false) {
		t.Fatal("wait key permitted allocation")
	}
	r.WorkflowJobID++
	if r.matchesConcurrentIdentity(true) {
		t.Fatal("misattributed wait")
	}
}
