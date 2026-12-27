//go:build linux

package tier1writer_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type unattendedDaemon struct {
	cfg    laneprovision.ProductionConfig
	source *laneprovision.GarmDemandSource
	p      *laneprovision.Provisioner
}

func openUnattendedDaemon(t *testing.T, x *tier1writer.UnattendedFixture, h *tier1writer.UnattendedHost, root string, transport ...laneprovision.WriterLaneAPI) unattendedDaemon {
	t.Helper()
	spec, tpl := h.Spec, h.Template
	marker := filepath.Join(root, "enrolled")
	cfg := laneprovision.ProductionConfig{Controller: x.Controller, AllowedRepositories: map[string][]int64{x.Group: {h.Numeric}}, AllowedWorkflows: map[string][]int64{x.Group: {h.Workflow}}, RepositoryIDs: map[int64]string{h.Numeric: spec.RepositoryID},
		PauseFile: filepath.Join(root, "pause"), DrainFile: filepath.Join(root, "drain"),
		Hosts: []laneprovision.HostConfig{{PoolScoped: h.PoolScoped, Host: spec.Host, LeaseEndpoint: tpl.LaneLeaseEndpoint, LeaseServerKeySHA256: tpl.LaneLeaseServerKeySHA256, OwnerEndpoint: tpl.OwnerEndpoint,
			OwnerKey: tpl.Route.OwnerKey, StorageKey: tpl.Route.StorageKey, PolicyGeneration: tpl.Route.PolicyGeneration, ExclusionPolicySHA256: tpl.Route.ExclusionPolicySHA256,
			FreeFloorBytes: tpl.Route.FreeFloor, OnboardedMarker: marker, Allocation: spec}}}
	numericByRepo := map[string]int64{}
	repos := map[int64]string{}
	for _, host := range x.Hosts {
		numericByRepo[host.Spec.RepositoryID] = host.Numeric
		repos[host.Numeric] = host.Spec.RepositoryID
	}
	cfg.AllowedRepositories[x.Group] = nil
	cfg.AllowedWorkflows[x.Group] = nil
	for _, host := range x.Hosts {
		cfg.AllowedRepositories[x.Group] = append(cfg.AllowedRepositories[x.Group], host.Numeric)
		cfg.AllowedWorkflows[x.Group] = append(cfg.AllowedWorkflows[x.Group], host.Workflow)
	}
	cfg.RepositoryIDs = repos
	source := &laneprovision.GarmDemandSource{Demand: x.Demand, Select: brokerinput.SelectStockLane, Planning: h.Client, Status: h.Client, GroupID: x.Group, NumericByGarmRepo: numericByRepo,
		Definitions: func(ctx context.Context, repo string, job int64) (int64, error) {
			return x.QueuedWorkflowDefinitionID(ctx, repo, job, numericByRepo[repo])
		}}

	var p *laneprovision.Provisioner
	var writer laneprovision.WriterLaneAPI = h.Client
	if len(transport) == 1 {
		writer = transport[0]
	}
	fx, err := laneprovision.NewProductionEffects(cfg, writer, source, h.Allocate, func(key laneprovision.LaneKey) (string, error) { return p.SealedAllocationDigest(key) })
	if err != nil {
		t.Fatal(err)
	}
	p, err = laneprovision.NewProvisioner(filepath.Join(root, "journal"), fx, 8)
	if err != nil {
		t.Fatal(err)
	}
	source.ReadyLanes = p.ReadyLaneBindings
	return unattendedDaemon{cfg, source, p}
}

func (d unattendedDaemon) drive(t *testing.T) laneprovision.DriveReport {
	t.Helper()
	report, err := d.p.DriveDemand(t.Context(), d.cfg, d.source)
	if err != nil {
		t.Fatalf("demand poll: %v", err)
	}
	return report
}

func issueQueuedLaneGrant(t *testing.T, x *tier1writer.UnattendedFixture, ttl ...time.Duration) {
	t.Helper()
	service, err := brokerinput.NewActiveService(x.Allocator, x.Demand, capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 100}, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	type reply struct {
		n   int
		err error
	}
	done := make(chan reply, 1)
	err = service.AttachGrantIssuer(func(ctx context.Context, gen uint64, batch admission.BrokerGrantBatch) (brokerinput.GrantCycleResult, error) {
		// The dynamic dispatcher issues the first guarded pool in the plan;
		// subsequent cycles replan against the first committed grant.
		if len(batch.Grants) > 1 {
			batch.Grants = batch.Grants[:1]
			batch.ID = tier1writer.DeterministicOperationID("dir-grant-batch", batch.ID)
		}
		if len(ttl) == 1 {
			batch.Grants[0].ExpiresAt = time.Now().UTC().Add(ttl[0])
		}
		result, err := x.Allocator.IssueGuardedDirGrant(ctx, tier1writer.GuardedDirGrantRequest{MutationHeader: tier1writer.MutationHeader{Generation: gen, OperationID: batch.ID}, Batch: batch})
		done <- reply{len(result.Grants), err}
		return brokerinput.GrantCycleResult{BatchID: batch.ID, Grants: result.Grants}, err
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = service.Run(ctx) }()
	defer func() { cancel(); <-stopped }()
	select {
	case got := <-done:
		if got.err != nil || got.n != 1 {
			t.Fatalf("planned grant count=%d err=%v", got.n, got.err)
		}
	case <-ctx.Done():
		t.Fatalf("no grant from managed queue: %+v", service.Snapshot())
	}
}

func TestUnattendedQueueRequiresApprovedGitHubParentRun(t *testing.T) {
	x := tier1writer.NewUnattendedFixture(t)
	host := x.Hosts[0]
	d := openUnattendedDaemon(t, x, host, t.TempDir())
	if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	const job = 91
	x.Queue(0, job)
	for _, tc := range []struct {
		name                 string
		repository, workflow int64
		mismatchedRepo       bool
	}{
		{"parent belongs to other repository", x.Hosts[1].Numeric, host.Workflow, true},
		{"workflow commissioned on other pool", host.Numeric, x.Hosts[1].Workflow, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x.SetQueuedRunMetadata(0, job, tc.repository, tc.workflow)
			def, err := d.source.Definitions(ctx, host.Spec.RepositoryID, job)
			if tc.mismatchedRepo {
				if err == nil || def != 0 {
					t.Fatalf("accepted foreign repository %d %v", def, err)
				}
			} else if err != nil || def != tc.workflow {
				t.Fatalf("expected independently returned definition %d, got %d %v", tc.workflow, def, err)
			}
			report, err := d.p.DriveDemand(ctx, d.cfg, d.source)
			if (err != nil) != tc.mismatchedRepo || report.Ready != nil || host.AllocationCount() != 0 {
				t.Fatalf("unexpected dispatch %+v, %v", report, err)
			}
			rows, err := x.Server.Store().ReadDirLaneReservations(ctx, x.Group)
			if err != nil || len(rows) != 0 {
				t.Fatalf("unauthorized run reserved capacity: %+v %v", rows, err)
			}
		})
	}
	x.SetQueuedRunMetadata(0, job, host.Numeric, host.Workflow)
	if d.drive(t).Ready == nil || host.AllocationCount() != 1 {
		t.Fatal("matching repository and workflow did not recover")
	}
}

func TestUnattendedTwoHostThreeJobTurnover(t *testing.T) {
	exerciseTwoHostTurnover(t, tier1writer.NewUnattendedFixture(t), 3)
}

func TestFirstBirthRolloutStartsWithoutFullHostAdmission(t *testing.T) {
	x := tier1writer.NewBirthOnlyRolloutFixture(t, func(controller, group, host string) string {
		return (laneprovision.LaneKey{Controller: controller, GroupID: group, Host: host, Epoch: 1}).AllocationID()
	})
	// Exercise both originals without supplying full host eligibility at any
	// point, including after writer restart, grant, launch and retirement.
	exerciseTwoHostTurnover(t, x, 2)
}

func TestFirstCommissionedTwoHostThreeJobTurnover(t *testing.T) {
	x := tier1writer.NewBirthUnattendedFixture(t, func(controller, group, host string) string {
		return (laneprovision.LaneKey{Controller: controller, GroupID: group, Host: host, Epoch: 1}).AllocationID()
	})
	original, _, err := x.Server.Store().LookupTier1Activation(t.Context())
	if err != nil || len(original.Spec.BirthScopes) != 2 || len(original.Spec.Owners) != 0 || len(original.Spec.Scopes) != 0 {
		t.Fatalf("expected two commissioned hosts awaiting first allocation, owners=%d, scopes=%d, pending=%d, err=%v", len(original.Spec.Owners), len(original.Spec.Scopes), len(original.Spec.BirthScopes), err)
	}
	state, err := x.Server.Store().ReadBrokerGrantState(t.Context())
	if err != nil || len(state.PoolProfiles) != 0 || len(state.Grants) != 0 {
		t.Fatalf("unexpected native capacity before first birth: profiles=%d grants=%d err=%v", len(state.PoolProfiles), len(state.Grants), err)
	}
	for _, h := range x.Hosts {
		routes, err := x.Server.Store().LiveDirLaneRoutes(t.Context(), h.Spec.Host)
		if err != nil || len(routes) != 0 || h.AllocationCount() != 0 {
			t.Fatalf("pre-existing host allocation on %s: routes=%d allocations=%d err=%v", h.Spec.Host, len(routes), h.AllocationCount(), err)
		}
	}
	receipts := exerciseTwoHostTurnover(t, x, 3)
	promoted, _, err := x.Server.Store().LookupTier1Activation(t.Context())
	if err != nil || promoted.PayloadHash != original.PayloadHash || len(promoted.Spec.Owners) != 2 || len(promoted.Spec.Scopes) != 2 {
		t.Fatalf("expected two promoted hosts with original activation, owners=%d scopes=%d err=%v", len(promoted.Spec.Owners), len(promoted.Spec.Scopes), err)
	}
	checkTurnoverWitness(t, x, receipts)
}

func exerciseTwoHostTurnover(t *testing.T, x *tier1writer.UnattendedFixture, jobs int) []tier1writer.GatewayDeleteResponse {
	t.Helper()
	roots := []string{t.TempDir(), t.TempDir()}
	daemons := make([]unattendedDaemon, 2)
	reopen := func() {
		for i, h := range x.Hosts {
			daemons[i] = openUnattendedDaemon(t, x, h, roots[i])
		}
	}
	reopen()
	// The journals and writer initially contain no allocation. Only this marker
	// is written by onboarding; daemon polls create every later allocation.
	for _, d := range daemons {
		if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if len(x.Server.GuardedDirRoutes()) != 0 {
		t.Fatal("pre-staged allocations before demand")
	}
	boot, err := x.Allocator.InstalledStatus(t.Context())
	if err != nil || !boot.LaneReplenishmentReady || boot.RetirementCustodyReady {
		t.Fatalf("template-only startup did not report a safe empty site: %+v %v", boot, err)
	}
	var receipts []tier1writer.GatewayDeleteResponse
	names := []string{"runner-original", "runner-successor", "runner-third"}
	hosts := []int{0, 1, 0}
	runnerIDs := []int64{123, 456, 789}
	for i, host := range hosts[:jobs] {
		job := int64(91 + i)
		x.Queue(host, job)
		d := daemons[host]
		if i == 0 {
			for _, file := range []string{d.cfg.PauseFile, d.cfg.DrainFile} {
				if err := os.WriteFile(file, []byte("held"), 0600); err != nil {
					t.Fatal(err)
				}
				if r := d.drive(t); r.Ready != nil || x.Hosts[host].AllocationCount() != 0 {
					t.Fatalf("pause/drain allocated a replacement: %+v", r)
				}
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
			}
		}
		// Both local daemons observe both repositories. Poll the other host first.
		order := []int{1 - host, host}
		var selected []laneprovision.LaneKey
		var reports []laneprovision.DriveReport
		for _, idx := range order {
			r := daemons[idx].drive(t)
			reports = append(reports, r)
			if r.Ready != nil {
				selected = append(selected, *r.Ready)
			}
		}
		if len(selected) != 1 || selected[0].Host != x.Hosts[host].Spec.Host {
			t.Fatalf("job %d selected lanes %+v, reports %+v", job, selected, reports)
		}

		rows, err := x.Server.Store().ReadDirLaneReservations(t.Context(), x.Group)
		if err != nil || len(rows) != i+1 || rows[i].State != "reserved" || rows[i].WorkflowJobID != job {
			t.Fatalf("reserve before grant: %+v %v", rows, err)
		}
		if i == 0 {
			// Reopen the single canonical ledger and both independent journals before issuance.
			x.Restart()
			reopen()
			d = daemons[host]
			reconnected, err := x.Allocator.InstalledStatus(t.Context())
			if err != nil || !reconnected.LaneReplenishmentReady || reconnected.GroupCharged[x.Group] != 1 {
				t.Fatalf("restart did not verify reserved resource and fence: %+v %v", reconnected, err)
			}
			if len(x.Server.GuardedDirRoutes()) != 1 || x.Hosts[host].AllocationCount() != 1 {
				t.Fatal("restart lost the only attached allocation")
			}
		}

		h := x.Hosts[host]
		policy := h.Template.Rollout.AdmittedHosts[h.Spec.Host]
		if policy.ProspectiveBirth {
			proved := false
			for _, route := range x.Server.GuardedDirRoutes() {
				if route.Allocation.Host != h.Spec.Host {
					continue
				}
				proved = true
				verify := x.Server.Store().VerifyPromotedDirBirthRoute
				if err := verify(t.Context(), route, policy.OnboardingConfigSHA256, h.Numeric); err != nil {
					t.Fatalf("exact promoted route was not authorized: %v", err)
				}
				if verify(t.Context(), route, strings.Repeat("f", 64), h.Numeric) == nil {
					t.Fatal("promotion authorized a changed onboarding pin")
				}
				if verify(t.Context(), route, policy.OnboardingConfigSHA256, x.Hosts[1-host].Numeric) == nil {
					t.Fatal("promotion authorized a different repository")
				}
				route.FreeFloor++
				if verify(t.Context(), route, policy.OnboardingConfigSHA256, h.Numeric) == nil {
					t.Fatal("promotion authorized a modified route")
				}
			}
			if !proved {
				t.Fatal("first birth did not attach a proven route")
			}
		}

		issueQueuedLaneGrant(t, x)
		_, retire := x.StartJob(host, job, names[i], runnerIDs[i])
		retire(false)
		rows, err = x.Server.Store().ReadDirLaneReservations(t.Context(), x.Group)
		if err != nil || rows[i].State != "consumed" {
			t.Fatalf("lost retirement charge: %+v %v", rows, err)
		}
		if i+1 < jobs {
			next := hosts[i+1]
			before := x.Hosts[next].AllocationCount()
			if host == 0 {
				x.QueueBoth(job, job+1)
			} else {
				x.QueueBoth(job+1, job)
			}
			if r := daemons[next].drive(t); r.Ready != nil || x.Hosts[next].AllocationCount() != before {
				t.Fatalf("successor allocated before physical proof: %+v", r)
			}
		}
		first := retire(true)
		receipts = append(receipts, first)
		second := retire(true)
		if first.Receipt != second.Receipt {
			t.Fatal("duplicate release changed original tombstone")
		}
		rows, err = x.Server.Store().ReadDirLaneReservations(t.Context(), x.Group)
		if err != nil || rows[i].State != "released" {
			t.Fatalf("release did not reach provisioner: %+v %v", rows, err)
		}
		x.Queue(host, 0)
		d.drive(t)
		key := laneprovision.LaneKey{Controller: x.Controller, GroupID: x.Group, Host: x.Hosts[host].Spec.Host, Epoch: rows[i].Epoch}
		st, err := d.p.LaneStatus(key)
		if err != nil || !st.Sealed {
			t.Fatalf("writer release not sealed in independent journal: %+v %v", st, err)
		}
		if i == 0 {
			if err := os.Remove(d.cfg.Hosts[0].OnboardedMarker); err != nil {
				t.Fatal(err)
			}
		}
		if i == 1 && jobs == 3 {
			if err := os.WriteFile(daemons[0].cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	state, err := x.Server.Store().ReadBrokerGrantState(t.Context())
	if err != nil || state.Allocated.Global.Runners != 0 || x.Hosts[0].AllocationCount() != int32(jobs-1) || x.Hosts[1].AllocationCount() != 1 {
		t.Fatalf("unexpected final balance %+v %v", state.Allocated, err)
	}
	if jobs == 3 {
		checkRetiredTurnoverHistory(t, x, receipts)
	}
	return receipts
}

// Both physical hosts are eligible for distinct queued jobs. The production
// daemons have independent locks and journals. Only the writer may choose the
// winner of the last slot.
func TestConcurrentUnattendedHostsShareOneReservation(t *testing.T) {
	x := tier1writer.NewUnattendedFixture(t)
	// B is the newer queued job. Its saved priority must win through the
	// same two independently polling daemons and enrolled writer as production.
	store := x.Server.Store()
	policy, err := store.BrokerPolicy(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for i := range policy.Repositories {
		if policy.Repositories[i].ID == x.Hosts[1].Spec.RepositoryID {
			policy.Repositories[i].Priority = 100
		}
	}
	act, auth, err := store.LookupTier1Activation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	env := admission.Tier1WriterEnvelope{OperationID: tier1writer.DeterministicOperationID("test-priority", "repo-b"), Role: admission.Tier1RoleOperator, CallerFingerprint: act.Spec.OperatorClientLeaf, Generation: auth.Generation}
	if _, _, err := store.ReplaceActiveBrokerPolicy(t.Context(), env, policy); err != nil {
		t.Fatal(err)
	}
	x.QueueBoth(91, 92)
	var daemons []unattendedDaemon
	start := make(chan struct{})
	results := make(chan laneprovision.DriveReport, 2)
	errs := make(chan error, 2)
	for _, h := range x.Hosts {
		d := openUnattendedDaemon(t, x, h, t.TempDir())
		daemons = append(daemons, d)
		if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
		go func() { <-start; r, err := d.p.DriveDemand(t.Context(), d.cfg, d.source); results <- r; errs <- err }()
	}
	close(start)
	var winners int
	for range 2 {
		r := <-results
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
		if r.Ready != nil {
			winners++
		}
	}
	rows, err := x.Server.Store().ReadDirLaneReservations(t.Context(), x.Group)
	if err != nil || len(rows) != 1 || winners != 1 || x.Hosts[0].AllocationCount()+x.Hosts[1].AllocationCount() != 1 {
		t.Fatalf("dual-host reservation winners=%d rows=%+v err=%v", winners, rows, err)
	}
	if rows[0].WorkflowJobID != 92 {
		t.Fatalf("last slot went to job %d", rows[0].WorkflowJobID)
	}
	if report := daemons[0].drive(t); report.Ready != nil {
		t.Fatalf("re-poll created while full: %+v", report)
	}
	snapshot, err := store.ReadSnapshot(t.Context())
	if err != nil || snapshot.FleetSummary == nil || snapshot.FleetSummary.Waits == nil || len(*snapshot.FleetSummary.Waits) != 1 || (*snapshot.FleetSummary.Waits)[0].JobID != "91" {
		t.Fatalf("canonical wait for A missing: %+v %v", snapshot.FleetSummary, err)
	}
	state, err := x.Server.Store().ReadBrokerGrantState(t.Context())
	if err != nil || state.Allocated.Global.Runners != 1 || len(state.Grants) != 0 {
		t.Fatalf("pre-grant accounting %+v %v", state.Allocated, err)
	}
}

func TestUnattendedUnderchargedBackingRefusedBeforeAllocation(t *testing.T) {
	x := tier1writer.NewUnattendedFixture(t)
	h := x.Hosts[0]
	store := x.Server.Store()
	profiles, err := store.CurrentBrokerPoolProfiles(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// One extra aligned physical block needs an additional MiB in the frozen charge.
	h.Spec.AllocatedBytes = (uint64(profiles[h.Spec.GARMPoolID].Resources.Disk) << 20) + 4096
	d := openUnattendedDaemon(t, x, h, t.TempDir())
	if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	x.Queue(0, 91)
	if r := d.drive(t); r.Ready != nil || h.AllocationCount() != 0 {
		t.Fatalf("oversized backing prepared %+v", r)
	}
	claims, err := store.ReadDirLaneReservations(t.Context(), x.Group)
	if err != nil || len(claims) != 0 {
		t.Fatalf("undercharged reservation %+v %v", claims, err)
	}
	snap, err := store.ReadSnapshot(t.Context())
	if err != nil || snap.FleetSummary == nil || snap.FleetSummary.Waits == nil || len(*snap.FleetSummary.Waits) != 1 || (*snap.FleetSummary.Waits)[0].Reason != "profile_disk_below_backing" {
		t.Fatalf("missing exact sizing refusal %+v %v", snap.FleetSummary, err)
	}
}

type loseCommittedReserve struct {
	*tier1writer.Client
	dropped bool
}

func (w *loseCommittedReserve) ReserveDirLane(ctx context.Context, req tier1writer.GuardedDirLaneReserveRequest) (tier1writer.GuardedDirLaneReserveResponse, error) {
	result, err := w.Client.ReserveDirLane(ctx, req)
	if err == nil && !w.dropped {
		w.dropped = true
		return tier1writer.GuardedDirLaneReserveResponse{}, fmt.Errorf("fixture lost committed reserve acknowledgement")
	}
	return result, err
}

func TestUnattendedLostRankedReservationReplaysAfterQueueChanges(t *testing.T) {
	x := tier1writer.NewUnattendedFixture(t)
	h := x.Hosts[0]
	root := t.TempDir()
	transport := &loseCommittedReserve{Client: h.Client}
	d := openUnattendedDaemon(t, x, h, root, transport)
	if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	x.Queue(0, 91)
	if r := d.drive(t); r.Ready != nil || !transport.dropped || h.AllocationCount() != 0 {
		t.Fatalf("ambiguous claim advanced to allocation: %+v", r)
	}
	rows, err := x.Server.Store().ReadDirLaneReservations(t.Context(), x.Group)
	if err != nil || len(rows) != 1 || rows[0].WorkflowJobID != 91 {
		t.Fatalf("missing original charge %+v %v", rows, err)
	}
	status, err := h.Client.ReadDirLaneStatus(t.Context(), tier1writer.GuardedDirLaneStatusRequest{Generation: rows[0].Generation, RequestKey: rows[0].RequestKey})
	if err != nil || !admission.DiskChargeCoversBacking(status.FrozenDiskMiB, h.Spec.AllocatedBytes) {
		t.Fatalf("host could not verify its frozen disk charge %+v %v", status, err)
	}
	x.Restart()
	x.Queue(1, 92)
	d = openUnattendedDaemon(t, x, h, root)
	if r := d.drive(t); r.Ready == nil || h.AllocationCount() != 1 {
		t.Fatalf("original selection did not recover %+v", r)
	}
	again, err := x.Server.Store().ReadDirLaneReservations(t.Context(), x.Group)
	if err != nil || len(again) != 1 || again[0] != rows[0] {
		t.Fatalf("replay changed charge or work %+v %v", again, err)
	}
}

type loseCommittedAttach struct {
	*tier1writer.Client
	dropped bool
}

func (w *loseCommittedAttach) AttachGuardedDirLane(ctx context.Context, req tier1writer.GuardedDirLaneAttachRequest) (tier1writer.MutationReceipt, error) {
	result, err := w.Client.AttachGuardedDirLane(ctx, req)
	if err == nil && !w.dropped {
		w.dropped = true
		return tier1writer.MutationReceipt{}, fmt.Errorf("fixture connection closed after committed attach")
	}
	return result, err
}

func TestUnattendedLostAttachAcknowledgementRestartsOnOriginal(t *testing.T) {
	x := tier1writer.NewUnattendedFixture(t)
	h := x.Hosts[0]
	root := t.TempDir()
	transport := &loseCommittedAttach{Client: h.Client}
	d := openUnattendedDaemon(t, x, h, root, transport)
	if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	x.Queue(0, 91)
	if r := d.drive(t); r.Ready != nil || !transport.dropped || h.AllocationCount() != 1 {
		t.Fatalf("uncertain attach lost the original hold: %+v", r)
	}
	first := x.Server.GuardedDirRoutes()
	if len(first) != 1 {
		t.Fatalf("commit before lost acknowledgement: %d", len(first))
	}
	x.Restart()
	d = openUnattendedDaemon(t, x, h, root)
	r := d.drive(t)
	routes := x.Server.GuardedDirRoutes()
	if r.Ready == nil || r.Ready.Epoch != 1 || h.AllocationCount() != 1 || len(routes) != 1 || first[0] != routes[0] {
		t.Fatalf("restart after attach: %+v", r)
	}
}

func TestUnattendedMixedSizeSlotsTransferExactCharges(t *testing.T) {
	x := tier1writer.NewUnattendedFixture(t, admission.Profile{Name: "heavy", CPUMillis: 3000, RAMMiB: 4096, DiskMiB: 8192})
	d := make([]unattendedDaemon, 2)
	for i, h := range x.Hosts {
		d[i] = openUnattendedDaemon(t, x, h, t.TempDir())
		if err := os.WriteFile(d[i].cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	x.QueueBoth(91, 92)
	start := make(chan struct{})
	ready := make(chan laneprovision.DriveReport, 2)
	errs := make(chan error, 2)
	for _, daemon := range d {
		go func() {
			<-start
			report, err := daemon.p.DriveDemand(t.Context(), daemon.cfg, daemon.source)
			ready <- report
			errs <- err
		}()
	}
	close(start)
	for range 2 {
		r := <-ready
		if err := <-errs; err != nil || r.Ready == nil {
			t.Fatalf("mixed-size reservation %+v %v", r, err)
		}
	}
	want := admission.Resources{CPU: 4000, RAM: 5120, Disk: 12288, Runners: 2}
	check := func(n int) {
		t.Helper()
		state, err := x.Server.Store().ReadBrokerGrantState(t.Context())
		if err != nil || len(state.Grants) != n || state.Allocated.Global != want {
			t.Fatalf("after %d grants: %+v %+v %v", n, state.Allocated, state.Grants, err)
		}
	}
	check(0)
	// Redeem B first although A's lane also belongs to the group. A retains
	// its independent reservation with the exact originally selected job.
	x.Queue(1, 92)
	issueQueuedLaneGrant(t, x)
	check(1)
	assertState := func(wantA, wantB string) {
		t.Helper()
		rows, err := x.Server.Store().ReadDirLaneReservations(t.Context(), x.Group)
		if err != nil || len(rows) != 2 {
			t.Fatalf("mixed-size rows %+v %v", rows, err)
		}
		for _, r := range rows {
			if r.WorkflowJobID == 91 && r.State == wantA && r.Pool == x.Hosts[0].Spec.GARMPoolID {
				continue
			}
			if r.WorkflowJobID == 92 && r.State == wantB && r.Pool == x.Hosts[1].Spec.GARMPoolID {
				continue
			}
			t.Fatalf("wrong transfer: %+v", r)
		}
	}
	assertState("reserved", "consumed")
	x.Queue(0, 91)
	issueQueuedLaneGrant(t, x)
	check(2)
	assertState("consumed", "consumed")
	_, retireB := x.StartJob(1, 92, "runner-successor", 456)
	_, retireA := x.StartJob(0, 91, "runner-original", 123)
	retireB(false)
	retireA(true)
	assertState("released", "consumed")
	state, err := x.Server.Store().ReadBrokerGrantState(t.Context())
	if err != nil || state.Allocated.Global != (admission.Resources{CPU: 3000, RAM: 4096, Disk: 8192, Runners: 1}) {
		t.Fatalf("heavy charge lost while retirement held: %+v %v", state.Allocated, err)
	}
	retireB(true)
	assertState("released", "released")
	state, err = x.Server.Store().ReadBrokerGrantState(t.Context())
	if err != nil || state.Allocated.Global != (admission.Resources{}) {
		t.Fatalf("final mixed-size balance: %+v %v", state.Allocated, err)
	}
}

func TestUnattendedDrainingHostWaitsForReconciliation(t *testing.T) {
	x := tier1writer.NewUnattendedFixture(t)
	d := openUnattendedDaemon(t, x, x.Hosts[0], t.TempDir())
	if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	x.Queue(0, 91)
	store := x.Server.Store()
	reconcile := func(available bool) {
		t.Helper()
		barrier, err := store.BeginReconciliation(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var inventory admission.InventorySnapshot
		for i, h := range x.Hosts {
			inventory.Hosts = append(inventory.Hosts, admission.HostObservation{Host: h.Spec.Host, ObservedAt: time.Now().UTC(), Healthy: i != 0 || available, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true})
		}
		if err := store.CompleteReconciliation(t.Context(), barrier, inventory); err != nil {
			t.Fatal(err)
		}
	}
	checkHeld := func() {
		t.Helper()
		if r := d.drive(t); r.Ready != nil || x.Hosts[0].AllocationCount() != 0 {
			t.Fatalf("unavailable host mutated: %+v", r)
		}
	}
	if err := store.SetHostMode(t.Context(), "host-a", "draining"); err != nil {
		t.Fatal(err)
	}
	reconcile(true)
	checkHeld()
	if err := store.SetHostMode(t.Context(), "host-a", "enabled"); err != nil {
		t.Fatal(err)
	}
	checkHeld()
	reconcile(false)
	checkHeld()
	reconcile(true)
	if r := d.drive(t); r.Ready == nil || r.Ready.Host != "host-a" || x.Hosts[0].AllocationCount() != 1 {
		t.Fatalf("fresh healthy host did not resume: %+v", r)
	}
}

func TestUnattendedExpiredStagedGrantRequiresOriginalDemand(t *testing.T) {
	x := tier1writer.NewUnattendedFixture(t)
	h := x.Hosts[0]
	d := openUnattendedDaemon(t, x, h, t.TempDir())
	if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	x.Queue(0, 91)
	if r := d.drive(t); r.Ready == nil {
		t.Fatal("expected original reserved lane")
	}
	issueQueuedLaneGrant(t, x, 750*time.Millisecond)
	state, err := x.Server.Store().ReadBrokerGrantState(t.Context())
	if err != nil || len(state.Grants) != 1 {
		t.Fatalf("original staged grant: %+v %v", state.Grants, err)
	}
	g := state.Grants[0]
	time.Sleep(time.Until(g.Spec.ExpiresAt) + time.Millisecond)
	if g.RedeemableAt(time.Now()) {
		t.Fatal("grant did not expire")
	}
	x.Restart()
	x.Queue(0, 93)
	if err := x.TryStockCreate(0, "runner-original"); err == nil {
		t.Fatal("altered job unexpectedly accepted")
	}
	x.Queue(1, 91)
	if err := x.TryStockCreate(0, "runner-original"); err == nil {
		t.Fatal("other repository unexpectedly accepted")
	}
	x.QueueLocked(0, 91, x.Hosts[1].Spec.RepositoryID)
	if err := x.TryStockCreate(0, "runner-original"); err == nil {
		t.Fatal("foreign queue lock unexpectedly accepted")
	}
	state, err = x.Server.Store().ReadBrokerGrantState(t.Context())
	if err != nil || len(state.Grants) != 1 || state.Grants[0].ID != g.ID || state.Grants[0].PendingDirCreate || state.Grants[0].State != "unused" || !state.Grants[0].StagedDirStorage || state.Allocated.Global.Runners != 1 || h.AllocationCount() != 1 || x.PhysicalStarts(0) != 0 {
		t.Fatalf("missing demand changed original charge or dispatched: %+v %v", state.Grants, err)
	}
	// Commit a fresh reconciliation after expiry. Revalidation must check
	// today's policy and host binding even when issuance predates the barrier.
	reconcile := func() {
		t.Helper()
		barrier, err := x.Server.Store().BeginReconciliation(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var inventory admission.InventorySnapshot
		for _, host := range x.Hosts {
			inventory.Hosts = append(inventory.Hosts, admission.HostObservation{Host: host.Spec.Host, ObservedAt: time.Now().UTC(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true})
		}
		if err := x.Server.Store().CompleteReconciliation(t.Context(), barrier, inventory); err != nil {
			t.Fatal(err)
		}
	}
	x.QueueLocked(0, 91, h.Spec.RepositoryID)
	if err := x.Server.Store().SetHostMode(t.Context(), h.Spec.Host, "draining"); err != nil {
		t.Fatal(err)
	}
	reconcile()
	if err := x.TryStockCreate(0, "runner-original"); err == nil {
		t.Fatal("draining host accepted expired grant")
	}
	state, err = x.Server.Store().ReadBrokerGrantState(t.Context())
	if err != nil || len(state.Grants) != 1 || state.Grants[0].PendingDirCreate || x.PhysicalStarts(0) != 0 || state.Allocated.Global.Runners != 1 {
		t.Fatalf("draining host was revalidated or released: %+v %v", state.Grants, err)
	}
	if err := x.Server.Store().SetHostMode(t.Context(), h.Spec.Host, "enabled"); err != nil {
		t.Fatal(err)
	}
	reconcile()
	// Stock GARM locks queued work to its own repository before CREATE.
	x.QueueLocked(0, 91, h.Spec.RepositoryID)
	h.HoldCommission(true)
	if err := x.TryStockCreate(0, "runner-original"); err == nil {
		t.Fatal("unavailable broker unexpectedly accepted stock CREATE")
	}
	state, err = x.Server.Store().ReadBrokerGrantState(t.Context())
	if err != nil || !state.Grants[0].PendingDirCreate || state.Grants[0].Superseded() || state.Grants[0].ID != g.ID || x.PhysicalStarts(0) != 0 {
		t.Fatalf("original revalidation and registration were not durably joined: %+v %v", state.Grants, err)
	}
	x.Restart()
	h.HoldCommission(false)
	if err := x.TryStockCreate(0, "runner-third"); err == nil || x.PhysicalStarts(0) != 0 {
		t.Fatal("different authentic registration took the original revalidation")
	}
	_, retire := x.StartJob(0, 91, "runner-original", 123)
	if err := x.TryStockCreate(0, "runner-original"); err == nil || x.PhysicalStarts(0) != 1 {
		t.Fatal("duplicate dispatched CREATE unexpectedly ran")
	}
	retire(false)
	state, err = x.Server.Store().ReadBrokerGrantState(t.Context())
	if err != nil || len(state.Grants) != 1 || state.Grants[0].ID != g.ID || state.Grants[0].State != "consumed" || state.Allocated.Global.Runners != 1 || h.AllocationCount() != 1 || x.PhysicalStarts(0) != 1 {
		t.Fatalf("revalidation did not use and retain the exact original: %+v %v", state.Grants, err)
	}
	retire(true)
	state, err = x.Server.Store().ReadBrokerGrantState(t.Context())
	if err != nil || state.Allocated.Global.Runners != 0 || len(state.Grants) != 1 || state.Grants[0].ID != g.ID {
		t.Fatalf("release lost original grant history: %+v %v", state.Grants, err)
	}
}

type proposalPolicy struct {
	*tier1writer.Client
	digest string
}

func (w *proposalPolicy) AttachGuardedDirLane(ctx context.Context, req tier1writer.GuardedDirLaneAttachRequest) (tier1writer.MutationReceipt, error) {
	req.Route.ExclusionPolicySHA256 = w.digest
	return w.Client.AttachGuardedDirLane(ctx, req)
}

func TestUnattendedDynamicExclusionNeedsIndependentAttestation(t *testing.T) {
	x := tier1writer.NewUnattendedFixture(t)
	h := x.Hosts[0]
	reported, wrong := strings.Repeat("a", 64), strings.Repeat("b", 64)
	w := &proposalPolicy{h.Client, wrong}
	d := openUnattendedDaemon(t, x, h, t.TempDir(), w)
	if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	x.Queue(0, 91)
	h.SetCustodyPolicy(reported, reported)
	assertHeld := func() {
		t.Helper()
		if r := d.drive(t); r.Ready != nil || len(x.Server.GuardedDirRoutes()) != 0 || h.AllocationCount() != 1 {
			t.Fatalf("unverified policy enrolled: %+v", r)
		}
	}
	assertHeld()
	w.digest = reported
	h.SetCustodyPolicy(reported, wrong)
	assertHeld()
	h.SetCustodyPolicy(reported, reported)
	r := d.drive(t)
	routes := x.Server.GuardedDirRoutes()
	if r.Ready == nil || len(routes) != 1 || routes[0].ExclusionPolicySHA256 != reported || h.AllocationCount() != 1 {
		t.Fatalf("verified per-allocation policy failed to enroll: %+v", r)
	}
	x.Restart()
	if restored := x.Server.GuardedDirRoutes(); len(restored) != 1 || restored[0] != routes[0] {
		t.Fatal("writer restart changed the verified original policy")
	}
	issueQueuedLaneGrant(t, x)
	h.SetCustodyPolicy(reported, wrong)
	if err := x.TryStockCreate(0, "runner-original"); err == nil || x.PhysicalStarts(0) != 0 {
		t.Fatal("policy drift after enrollment reached native CREATE")
	}
	state, err := x.Server.Store().ReadBrokerGrantState(t.Context())
	if err != nil || len(state.Grants) != 1 || state.Grants[0].State != "unused" || state.Allocated.Global.Runners != 1 {
		t.Fatalf("policy drift lost the staged charge: %+v %v", state.Grants, err)
	}
}
