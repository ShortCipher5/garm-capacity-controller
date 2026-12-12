//go:build linux

package admission

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestRepositoryPauseAndSafeControllerUnlink(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	const repoID = "11111111-2222-4333-8444-555555555555"
	const poolID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

	store, err := OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), Config{
		Global: Resources{CPU: 8000, RAM: 16384, Runners: 4},
		Hosts: map[string]Host{
			"host-1": {Budget: Resources{CPU: 8000, RAM: 16384, Runners: 4}, Mode: "disabled", Healthy: true, ObservedAt: now},
		},
		Pools:             map[string]Pool{poolID: {Budget: Resources{CPU: 8000, RAM: 16384, Runners: 4}, Hosts: []string{"host-1"}}},
		MaxObservationAge: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer store.Close()
	store.now = func() time.Time { return now }

	// Link repository + pool in broker_policy.
	if err := store.ReplaceBrokerPolicy(ctx, BrokerPolicy{
		Revision: 0,
		Repositories: []BrokerRepositoryPolicy{{
			ID: repoID, Weight: 2, MaxRunners: 4,
			Pools: []BrokerPoolPolicy{{ID: poolID, MaxRunners: 4, WarmIdle: 1}},
		}},
		Groups: []ServerGroup{},
	}); err != nil {
		t.Fatalf("ReplaceBrokerPolicy: %v", err)
	}

	// Unlink refused while caps > 0.
	life0, err := store.ReadRepositoryLifecycle(ctx, repoID)
	if err != nil {
		t.Fatalf("ReadRepositoryLifecycle: %v", err)
	}
	if life0.UnlinkReady || life0.ClaimsPaused || !life0.InBrokerPolicy {
		t.Fatalf("expected unlink blocked while caps>0, got %+v", life0)
	}
	if _, err := store.UnlinkRepository(ctx, life0.PolicyRevision, repoID, "try before pause"); !errors.Is(err, ErrRepositoryUnlinkBlocked) {
		t.Fatalf("expected ErrRepositoryUnlinkBlocked before pause, got %v", err)
	}

	// Pause repository claims atomically.
	rev1, err := store.PauseRepositoryClaims(ctx, life0.PolicyRevision, repoID, "pause for drain")
	if err != nil || rev1 != 2 {
		t.Fatalf("PauseRepositoryClaims rev=%d err=%v", rev1, err)
	}

	// Seed an active reservation on poolID -> unlink must still block.
	if _, err := store.db.ExecContext(ctx, `INSERT INTO reservations(request_key,pool,host,cpu,ram,disk,runners,state,created_at,accounting_version)
VALUES('req-repo-1',?,'host-1',2000,4096,0,1,'running',?,27)`, poolID, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("seed reservation: %v", err)
	}
	lifeBusy, err := store.ReadRepositoryLifecycle(ctx, repoID)
	if err != nil {
		t.Fatalf("ReadRepositoryLifecycle busy: %v", err)
	}
	if !lifeBusy.ClaimsPaused || lifeBusy.UnlinkReady || lifeBusy.ActiveReservations != 1 {
		t.Fatalf("expected unlink blocked by active reservation, got %+v", lifeBusy)
	}
	if _, err := store.UnlinkRepository(ctx, rev1, repoID, "try while busy"); !errors.Is(err, ErrRepositoryUnlinkBlocked) {
		t.Fatalf("expected ErrRepositoryUnlinkBlocked with active reservation, got %v", err)
	}

	// Clear reservation -> unlink succeeds atomically and preserves audit + repository_unlinks row.
	if _, err := store.db.ExecContext(ctx, "DELETE FROM reservations WHERE request_key='req-repo-1'"); err != nil {
		t.Fatalf("clear reservation: %v", err)
	}
	lifeReady, err := store.ReadRepositoryLifecycle(ctx, repoID)
	if err != nil || !lifeReady.UnlinkReady {
		t.Fatalf("expected UnlinkReady=true, got %+v err=%v", lifeReady, err)
	}
	rev2, err := store.UnlinkRepository(ctx, rev1, repoID, "unlink drained repo")
	if err != nil || rev2 != 3 {
		t.Fatalf("UnlinkRepository rev=%d err=%v", rev2, err)
	}

	after, err := store.ReadRepositoryLifecycle(ctx, repoID)
	if err != nil || after.InBrokerPolicy {
		t.Fatalf("expected repository unlinked from broker_policy, got %+v err=%v", after, err)
	}
	var unlinks int
	if err := store.db.QueryRowContext(ctx, "SELECT count(*) FROM repository_unlinks WHERE repository_id=?", repoID).Scan(&unlinks); err != nil || unlinks != 1 {
		t.Fatalf("expected durable repository_unlinks row, count=%d err=%v", unlinks, err)
	}
}

func TestSavedRepositoryPauseSurvivesRestartAndConflictingEdits(t *testing.T) {
	ctx := t.Context()
	const a = "00000000-0000-4000-8000-000000000001"
	const b = "00000000-0000-4000-8000-000000000002"
	const pool = "00000000-0000-4000-8000-000000000003"
	path := filepath.Join(t.TempDir(), "ledger.db")
	store, err := OpenSQLite(path, fixture(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	original := BrokerRepositoryPolicy{ID: a, Weight: 2, MaxRunners: 7, Pools: []BrokerPoolPolicy{{ID: pool, MaxRunners: 3, WarmIdle: 1}}}
	other := BrokerRepositoryPolicy{ID: b, Weight: 1, MaxRunners: 2, Pools: []BrokerPoolPolicy{}}
	policy := BrokerPolicy{Repositories: []BrokerRepositoryPolicy{original, other}}
	if err := store.ReplaceBrokerPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PauseRepositoryClaims(ctx, 1, a, "maintenance"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PauseRepositoryClaims(ctx, 2, b, "maintenance"); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenSQLite(path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	view, err := store.ReadRepositoryLifecycle(ctx, a)
	if err != nil || view.ResumeLimits == nil || !sameRepositoryPolicy(*view.ResumeLimits, original) {
		t.Fatalf("lost original limits after restart: %+v %v", view, err)
	}
	if _, err := store.ResumeRepositoryClaims(ctx, 2, a, "stale request"); !errors.Is(err, ErrBrokerConflict) {
		t.Fatalf("stale resume: %v", err)
	}
	if _, err := store.ResumeRepositoryClaims(ctx, 3, a, "back online"); err != nil {
		t.Fatal(err)
	}
	policy, err = store.BrokerPolicy(ctx)
	if err != nil || !sameRepositoryPolicy(policy.Repositories[0], original) {
		t.Fatalf("restored policy: %+v %v", policy, err)
	}
	// Changing the already-paused repository replaces its previous intent.
	policy.Repositories[1].Weight++
	if err := store.ReplaceBrokerPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ResumeRepositoryClaims(ctx, 5, b, "old intent"); !errors.Is(err, ErrRepositoryResumeUnavailable) {
		t.Fatalf("invalid old intent: %v", err)
	}
	// A generic admin policy replacement cannot skip the explicit unlink
	// audit or orphan a live pool by removing the row from the editor.
	policy.Revision = 5
	policy.Repositories = policy.Repositories[:1]
	if err := store.ReplaceBrokerPolicyForHandoff(ctx, policy, ""); !errors.Is(err, ErrRepositoryUnlinkBlocked) {
		t.Fatalf("removed repository using settings editor: %v", err)
	}
	policy.Repositories = []BrokerRepositoryPolicy{original, {ID: b, Weight: 2, Pools: []BrokerPoolPolicy{}}}
	policy.Repositories[0].Pools = []BrokerPoolPolicy{}
	if err := store.ReplaceBrokerPolicyForHandoff(ctx, policy, ""); !errors.Is(err, ErrRepositoryUnlinkBlocked) {
		t.Fatalf("removed active pool using settings editor: %v", err)
	}
}
