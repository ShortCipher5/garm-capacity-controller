//go:build linux

package nativecontroller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestStockDeleteCurrentReadAndFencedRetirementRefuseFallbacksBusyStaleAndReplacements(t *testing.T) {
	ctx := context.Background()
	// Race builds can take longer for SQLite and the authenticated reads
	// that settle the intentionally lost DELETE response.
	f, owner, source := setupGuardedCreateFixtureWithBudget(t, "", 10*time.Second)

	created, err := f.c.ExecuteGuardedOriginal(ctx, f.plan, f.host, f.auth, f.digest, source)
	if err != nil {
		t.Fatalf("ExecuteGuardedOriginal failed: %v", err)
	}
	rawHandle := created.Handle.Handle.String()
	owner.mu.Lock()
	startClaim := owner.start
	owner.mu.Unlock()
	if startClaim.ID != created.Physical.StartStepClaimID || startClaim.PermitID != created.Physical.PermitID ||
		startClaim.ClaimedAt.IsZero() || created.Physical.RecordedAt.Before(startClaim.ClaimedAt) {
		t.Fatal("fixture did not retain this allocation's exact START claim and physical binding")
	}
	validStartedAt := created.Physical.RecordedAt.Add(time.Nanosecond)

	// 1. Refuse missing or runner-name-fallback handles (stock GARM v0.2.2 failed CREATE cleanup).
	for _, badHandle := range []string{"", "runner-test", "not-a-valid-handle"} {
		if err := f.c.CheckGuardedDeleteHandle(ctx, f.auth, badHandle); !errors.Is(err, admission.ErrStockDeleteIdentity) {
			t.Fatalf("expected ErrStockDeleteIdentity for %q, got %v", badHandle, err)
		}
		if _, err := f.c.RetireFenced(ctx, f.auth, badHandle); !errors.Is(err, admission.ErrStockDeleteIdentity) {
			t.Fatalf("expected ErrStockDeleteIdentity from RetireFenced for %q, got %v", badHandle, err)
		}
	}

	// 2. Idle runner without job completion/root fence is refused (existing idle runners can still accept jobs).
	if _, err := f.c.RetireFenced(ctx, f.auth, rawHandle); !errors.Is(err, admission.ErrRunnerNotDrained) {
		t.Fatalf("expected ErrRunnerNotDrained for idle runner, got %v", err)
	}

	// Set up mock GitHub job lifecycle server for this exact bound runner (RunnerID 777).
	var jobMu sync.Mutex
	jobStatus := "completed"
	// Deliberately start with a completion whose job predates the held START.
	startedAt := startClaim.ClaimedAt.Add(-time.Nanosecond)
	completedAt := validStartedAt
	var ghURL string
	ghServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jobMu.Lock()
		defer jobMu.Unlock()
		if r.Method != http.MethodGet || r.URL.Path != "/repos/example/disposable/actions/jobs/501" {
			w.WriteHeader(404)
			return
		}
		var conclusion, end any
		if jobStatus == "completed" {
			conclusion = "success"
			end = completedAt
		}
		json.NewEncoder(w).Encode(map[string]any{
			"id":           501,
			"run_id":       88,
			"run_attempt":  1,
			"runner_id":    777,
			"runner_name":  "runner-test",
			"url":          ghURL + r.URL.Path,
			"run_url":      ghURL + "/repos/example/disposable/actions/runs/88",
			"status":       jobStatus,
			"conclusion":   conclusion,
			"started_at":   startedAt,
			"completed_at": end,
		})
	}))
	t.Cleanup(ghServer.Close)
	ghURL = ghServer.URL
	ghRoots := x509.NewCertPool()
	ghRoots.AddCert(ghServer.Certificate())
	repo := demandrepair.Repository{
		GarmID: "22222222-2222-4222-8222-222222222222",
		Host:   "github.com",
		Owner:  "example",
		Name:   "disposable",
	}
	ghClient, err := demandrepair.NewGitHub(ghServer.URL, "github.com", "token", func(context.Context, string) (string, error) {
		return "token", nil
	}, &tls.Config{RootCAs: ghRoots}, []demandrepair.Repository{repo})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ghClient.Close)

	// Authentication and an exact runner ID are not enough: a completed job
	// that started before this native START cannot establish lineage or drain.
	preStartObs, err := ghClient.ObserveJobLifecycle(ctx, repo, 501, source.Observation())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.RecordNativeJob(ctx, created.Physical.PermitID, preStartObs); !errors.Is(err, admission.ErrNativeJob) {
		t.Fatalf("expected ErrNativeJob for pre-START completion, got %v", err)
	}
	if _, err := f.c.RetireFenced(ctx, f.auth, rawHandle); !errors.Is(err, admission.ErrRunnerNotDrained) {
		t.Fatalf("pre-START completion authorized retirement: %v", err)
	}
	preStartSnap, err := f.s.Snapshot(ctx)
	if err != nil || preStartSnap.Allocated.Global.Runners != 1 {
		t.Fatalf("pre-START completion changed the original charge: %+v (err=%v)", preStartSnap.Allocated.Global, err)
	}
	owner.mu.Lock()
	preStartStops, preStartDeletes := owner.stopCalls, owner.deleteCalls
	owner.mu.Unlock()
	if preStartStops != 0 || preStartDeletes != 0 {
		t.Fatalf("pre-START completion made retirement calls: stop=%d delete=%d", preStartStops, preStartDeletes)
	}

	// This fixture's real guarded START already succeeded above. Observe the
	// exact same post-START job window first in progress, then completed.
	jobMu.Lock()
	jobStatus = "in_progress"
	startedAt = validStartedAt
	jobMu.Unlock()
	// 3. Busy runner (in_progress job) is refused with ErrRunnerBusy.
	inProgObs, err := ghClient.ObserveJobLifecycle(ctx, repo, 501, source.Observation())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.RecordNativeJob(ctx, created.Physical.PermitID, inProgObs); err != nil {
		t.Fatal(err)
	}
	if _, err := f.c.RetireFenced(ctx, f.auth, rawHandle); !errors.Is(err, admission.ErrRunnerBusy) {
		t.Fatalf("expected ErrRunnerBusy for busy runner, got %v", err)
	}

	// Drain runner: job completes and guest init records process_tree_exited_unqualified + guest_network_closed.
	jobMu.Lock()
	jobStatus = "completed"
	completedAt = inProgObs.Record().ObservedAt.Add(time.Nanosecond)
	jobMu.Unlock()
	compObs, err := ghClient.ObserveJobLifecycle(ctx, repo, 501, source.Observation())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.RecordNativeJob(ctx, created.Physical.PermitID, compObs); err != nil {
		t.Fatal(err)
	}
	// A terminal job alone cannot authorize drain without a root journal.
	if _, err := f.c.RetireFenced(ctx, f.auth, rawHandle); !errors.Is(err, admission.ErrRunnerNotDrained) {
		t.Fatalf("completed job without journal authorized retirement: %v", err)
	}
	journalRecordedAt := compObs.Record().ObservedAt.Add(time.Nanosecond)
	owner.mu.Lock()
	owner.journalRecordedAt = journalRecordedAt
	owner.mu.Unlock()

	firstJournal, err := nativeidentity.ObserveProtectedJournal(ctx, f.c.owner, created.Physical.PermitID)
	if err != nil || !firstJournal.Valid() || !firstJournal.Record().RecordAt.Equal(journalRecordedAt) {
		t.Fatalf("fixture did not serve the expected retained journal: %v", err)
	}
	secondJournal, err := nativeidentity.ObserveProtectedJournal(ctx, f.c.owner, created.Physical.PermitID)
	if err != nil || !secondJournal.Valid() || secondJournal.Record() != firstJournal.Record() {
		t.Fatalf("repeated authenticated GET changed the fixture journal: %v", err)
	}

	// 4. Same-name replacement on live host is refused by StockDeleteCurrentRead before STOP/DELETE.
	for _, drift := range []struct {
		name  string
		apply func(*guardedOwnerFixture)
		reset func(*guardedOwnerFixture)
	}{
		{
			name:  "replacement-uuid",
			apply: func(o *guardedOwnerFixture) { o.liveResourceID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" },
			reset: func(o *guardedOwnerFixture) { o.liveResourceID = "" },
		},
		{
			name:  "replacement-generation",
			apply: func(o *guardedOwnerFixture) { o.liveGeneration = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" },
			reset: func(o *guardedOwnerFixture) { o.liveGeneration = "" },
		},
		{
			name:  "replacement-dataset-guid",
			apply: func(o *guardedOwnerFixture) { o.liveDatasetGUID = "55555" },
			reset: func(o *guardedOwnerFixture) { o.liveDatasetGUID = "" },
		},
		{
			name:  "replacement-pidns-inode",
			apply: func(o *guardedOwnerFixture) { o.livePIDNSInode = 9999999 },
			reset: func(o *guardedOwnerFixture) { o.livePIDNSInode = 0 },
		},
	} {
		owner.mu.Lock()
		drift.apply(owner)
		owner.mu.Unlock()
		if err := f.c.CheckGuardedDeleteHandle(ctx, f.auth, rawHandle); !errors.Is(err, admission.ErrStockDeleteIdentity) {
			t.Fatalf("%s: expected ErrStockDeleteIdentity from CheckGuardedDeleteHandle, got %v", drift.name, err)
		}
		if _, err := f.c.RetireFenced(ctx, f.auth, rawHandle); !errors.Is(err, admission.ErrStockDeleteIdentity) {
			t.Fatalf("%s: expected ErrStockDeleteIdentity from RetireFenced, got %v", drift.name, err)
		}
		owner.mu.Lock()
		drift.reset(owner)
		if owner.stopCalls != 0 || owner.deleteCalls != 0 {
			owner.mu.Unlock()
			t.Fatalf("%s: replacement triggered STOP/DELETE (%d/%d)", drift.name, owner.stopCalls, owner.deleteCalls)
		}
		owner.mu.Unlock()
	}

	// 5. Stale/replaced owner is refused before STOP/DELETE.
	owner.mu.Lock()
	origIncarnation := owner.incarnation
	owner.incarnation = strings.Repeat("5", 64)
	owner.mu.Unlock()
	if _, err := f.c.RetireFenced(ctx, f.auth, rawHandle); !errors.Is(err, admission.ErrNativeOwnerFence) {
		t.Fatalf("expected ErrNativeOwnerFence on stale owner, got %v", err)
	}
	owner.mu.Lock()
	owner.incarnation = origIncarnation
	owner.mode = "retire-delete-lost-ack"
	owner.mu.Unlock()

	// 6. Authentic drained runner passes StockDeleteCurrentRead, reconciles lost ACK on DELETE without repeating STOP/DELETE, and keeps reservation charged.
	if err := f.c.CheckGuardedDeleteHandle(ctx, f.auth, rawHandle); err != nil {
		t.Fatalf("CheckGuardedDeleteHandle failed on valid original: %v", err)
	}
	if _, err := f.s.RequestNativeRetirement(ctx, created.Physical.PermitID, secondJournal, f.c.policy); err != nil {
		t.Fatalf("recording the original retirement intent: %v", err)
	}
	assertHeldState := func(want admission.GuardedTier1AllocationState) {
		t.Helper()
		report, err := f.s.InspectGuardedTier1Status(ctx)
		if err != nil || len(report.RunnerAllocations) != 1 || report.RunnerAllocations[0].PermitID != created.Physical.PermitID ||
			report.RunnerAllocations[0].ChargedRunners != 1 || report.RunnerAllocations[0].State != want {
			t.Fatalf("status did not distinguish %s for the original held runner: %+v (err=%v)", want, report.RunnerAllocations, err)
		}
	}
	assertHeldState(admission.Tier1StateBlockedRetirementOutcome)
	retired, err := f.c.RetireFenced(ctx, f.auth, rawHandle)
	if err != nil {
		t.Fatalf("RetireFenced failed to reconcile lost DELETE ACK: %v", err)
	}
	if retired.StopState != "succeeded" || retired.DeleteState != "succeeded" || retired.ReleaseAuthorized || retired.DeleteClaimID == "" {
		t.Fatalf("unexpected FencedRetirementResult: %+v", retired)
	}
	assertHeldState(admission.Tier1StateBlockedAwaitingPhysProof)
	// Idempotent retry after completion never repeats STOP or DELETE.
	retiredAgain, err := f.c.RetireFenced(ctx, f.auth, rawHandle)
	if err != nil || retiredAgain != retired {
		t.Fatalf("idempotent RetireFenced retry mismatch: %+v vs %+v (err=%v)", retiredAgain, retired, err)
	}
	owner.mu.Lock()
	stops, deletes := owner.stopCalls, owner.deleteCalls
	owner.mu.Unlock()
	if stops != 1 || deletes != 1 {
		t.Fatalf("expected exactly 1 STOP and 1 DELETE, got stop=%d delete=%d", stops, deletes)
	}
	snap, err := f.s.Snapshot(ctx)
	if err != nil || snap.Allocated.Global.Runners != 1 {
		t.Fatalf("STOP/DELETE alone must not release reservation; got %+v (err=%v)", snap.Allocated.Global, err)
	}
}
