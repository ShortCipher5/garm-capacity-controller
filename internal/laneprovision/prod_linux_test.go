//go:build linux

package laneprovision

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// fakeLaneWriter mirrors the writer-side ledger invariants — atomic lane
// reservation (one active per group, owner-bound, replay by lane id), cap
// accounting and the lane-attach supersede rule — so the production entry
// point is exercised against the same guarantees the real writer enforces,
// without live infrastructure.
type fakeLaneWriter struct {
	mu          sync.Mutex
	charges     map[string]string // pool -> request key
	reserved    map[string]admission.DirLaneReservation
	attachCalls int
	attachErr   error
	planningErr error
	superseded  map[string]string // request key -> superseded digest
	blockAttach bool
	reserveErr  error
	releaseErr  error
}

func (f *fakeLaneWriter) ReadPlanningState(ctx context.Context) (tier1writer.PlanningStateResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.planningErr != nil {
		return tier1writer.PlanningStateResponse{}, f.planningErr
	}
	out := tier1writer.PlanningStateResponse{Generation: 7}
	for pool, key := range f.charges {
		out.Charges = append(out.Charges, admission.BrokerPlanningCharge{ID: key, Pool: pool})
	}
	return out, nil
}

// ReserveDirLane implements the same atomic claim the writer ledger
// enforces: exactly one active reservation per group, bound to the lane,
// epoch and admitted work; a retry by the same lane recovers the original.
func (f *fakeLaneWriter) ReserveDirLane(ctx context.Context, req tier1writer.GuardedDirLaneReserveRequest) (tier1writer.GuardedDirLaneReserveResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reserveErr != nil {
		return tier1writer.GuardedDirLaneReserveResponse{}, f.reserveErr
	}
	in := req.Reservation
	if row, ok := f.reserved[in.LaneID]; ok {
		if row.State == "reserved" && row.GroupID == in.GroupID && row.Epoch == in.Epoch &&
			row.RepositoryNumericID == in.RepositoryNumericID && row.WorkflowDefinitionID == in.WorkflowDefinitionID &&
			row.WorkflowJobID == in.WorkflowJobID {
			return tier1writer.GuardedDirLaneReserveResponse{Reservation: row}, nil
		}
		return tier1writer.GuardedDirLaneReserveResponse{}, errors.New("dir_held")
	}
	if len(f.charges) > 0 {
		return tier1writer.GuardedDirLaneReserveResponse{}, admission.ErrDirLaneCapacityHeld
	}
	for _, row := range f.reserved {
		if row.GroupID == in.GroupID && row.State == "reserved" {
			return tier1writer.GuardedDirLaneReserveResponse{}, admission.ErrDirLaneCapacityHeld
		}
	}
	in.State = "reserved"
	in.Generation = 7
	f.reserved[in.LaneID] = in
	return tier1writer.GuardedDirLaneReserveResponse{Reservation: in}, nil
}

// ReleaseDirLane frees only the owning lane's active reservation; consumed
// or unknown lanes never free capacity here.
func (f *fakeLaneWriter) ReleaseDirLane(ctx context.Context, req tier1writer.GuardedDirLaneReleaseRequest) (tier1writer.MutationReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.releaseErr != nil {
		return tier1writer.MutationReceipt{}, f.releaseErr
	}
	row, ok := f.reserved[req.LaneID]
	if !ok {
		return tier1writer.MutationReceipt{}, nil
	}
	if row.State != "reserved" {
		return tier1writer.MutationReceipt{}, errors.New("dir_held")
	}
	row.State = "released"
	f.reserved[req.LaneID] = row
	return tier1writer.MutationReceipt{OperationID: req.OperationID, Generation: req.Generation}, nil
}

func (f *fakeLaneWriter) AttachGuardedDirLane(ctx context.Context, req tier1writer.GuardedDirLaneAttachRequest) (tier1writer.MutationReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attachCalls++
	if f.blockAttach || f.attachErr != nil {
		return tier1writer.MutationReceipt{}, errors.New("dir_held")
	}
	if req.Route.Allocation.GARMPoolID == "" || !req.Route.ValidDeployed() {
		return tier1writer.MutationReceipt{}, errors.New("dir_held")
	}
	f.charges[req.Route.Allocation.GARMPoolID] = req.RequestKey
	if req.SupersedesAllocationSHA256 != "" {
		f.superseded[req.RequestKey] = req.SupersedesAllocationSHA256
	}
	return tier1writer.MutationReceipt{OperationID: req.OperationID, Generation: req.Generation}, nil
}

// stagedTestAllocation builds a fully valid staged allocation identity for
// the spec, so EnrollGeneration's positive Valid checks pass exactly.
func stagedTestAllocation(spec dircustody.AllocateSpec) dircustody.AllocationResult {
	loopIndex := uint32(8)
	return dircustody.AllocationResult{
		Allocation: nativeidentity.DirAllocation{
			Version:        nativeidentity.DirStagedAllocationVersion,
			StorageBackend: nativeidentity.DirStorageBackend,
			ID:             spec.AllocationID, RequestKey: spec.AllocationID,
			Controller: spec.Controller, RepositoryID: spec.RepositoryID, GroupID: spec.GroupID,
			Host: spec.Host, GARMPoolID: spec.GARMPoolID, NativeProject: spec.NativeProject,
			NativePool: spec.NativePool, NativeServerKey: spec.NativeServerKey, NativeOrigin: spec.NativeOrigin,
			NativeScope: spec.NativeScope, DomainID: spec.DomainID, PolicyDigest: spec.PolicyDigest,
			OwnerIncarnation: spec.OwnerIncarnation, OwnerScopeSHA256: spec.OwnerScopeSHA256,
			BootID:              "44444444-4444-4444-8444-444444444444",
			KernelRelease:       "6.12.99-test",
			MountNamespaceInode: 4026531840,
			BackingDirectory:    nativeidentity.DirMount{MountID: 900, Inode: 10, DeviceMajor: 253, DeviceMinor: 1},
			BackingFile:         nativeidentity.DirMount{MountID: 900, Inode: 11, DeviceMajor: 253, DeviceMinor: 1},
			SourceDirectory:     nativeidentity.DirMount{MountID: 901, Inode: 2, DeviceMajor: 7, DeviceMinor: loopIndex},
			LoopIndex:           loopIndex, DiskSequence: 77,
			FilesystemUUID: "55555555-5555-4555-8555-555555555555",
			AllocatedBytes: spec.AllocatedBytes,
		},
	}
}

// fakeAllocator returns a staged allocation identity derived from the spec so
// identity assertions stay exact.
type fakeAllocator struct {
	calls    int
	err      error
	failNext int
	specs    []dircustody.AllocateSpec
}

func (f *fakeAllocator) run(ctx context.Context, spec dircustody.AllocateSpec) (dircustody.AllocationResult, error) {
	f.calls++
	f.specs = append(f.specs, spec)
	if f.failNext > 0 {
		f.failNext--
		return dircustody.AllocationResult{}, dircustody.ErrHeld
	}
	if f.err != nil {
		return dircustody.AllocationResult{}, f.err
	}
	return stagedTestAllocation(spec), nil
}

// fakeDemand is an in-memory DemandSource with explicit queue and release
// control so each turnover step is deterministic.
type fakeDemand struct {
	queued   []DemandItem
	released []LaneKey
}

func (f *fakeDemand) Queued(ctx context.Context) ([]DemandItem, error) { return f.queued, nil }
func (f *fakeDemand) Released(ctx context.Context) ([]LaneKey, error)  { return f.released, nil }

func prodTestConfig(root string, hosts ...string) ProductionConfig {
	h := func(c string) string {
		sum := sha256.Sum256([]byte("lane-prod-test-pin\x00" + c))
		return hex.EncodeToString(sum[:])
	}
	cfg := ProductionConfig{
		Controller: "controller-a",
		AllowedRepositories: map[string][]int64{
			"88888888-8888-4888-8888-888888888888": {101, 102},
		},
		AllowedWorkflows: map[string][]int64{
			"88888888-8888-4888-8888-888888888888": {9001},
		},
		RepositoryIDs: map[int64]string{
			101: "11111111-1111-4111-8111-111111111111",
			102: "22222222-2222-4222-8222-222222222222",
		},
		Hosts: []HostConfig{},
	}
	for i, host := range hosts {
		marker := filepath.Join(root, "onboarded-"+host)
		if err := os.WriteFile(marker, []byte("onboarded\n"), 0o600); err != nil {
			panic(err)
		}
		cfg.Hosts = append(cfg.Hosts, HostConfig{
			Host:                  host,
			LeaseEndpoint:         "https://127.0.0.1:1001",
			LeaseServerKeySHA256:  h("5"),
			OwnerEndpoint:         "https://127.0.0.1:2001",
			OwnerKey:              h("a"),
			StorageKey:            h("b"),
			PolicyGeneration:      3,
			ExclusionPolicySHA256: h("c"),
			FreeFloorBytes:        1 << 20,
			OnboardedMarker:       marker,
			Allocation: dircustody.AllocateSpec{
				AllocationID: h("0"), Controller: "controller-a", RepositoryID: "11111111-1111-4111-8111-111111111111",
				GroupID: "88888888-8888-4888-8888-888888888888", Host: host, GARMPoolID: fmt.Sprintf("33333333-3333-4333-8333-%012d", i),
				NativeProject: "default", NativePool: "guarded", NativeServerKey: h("d"), NativeOrigin: h("e"),
				NativeScope: h("f"), DomainID: h("1"), PolicyDigest: h("2"), OwnerIncarnation: h("3"),
				OwnerScopeSHA256: h("4"), BackingDirectory: "/backing", BackingFileName: "alloc.img",
				SourceDirectory: "/mounts/source", AllocatedBytes: 1 << 20,
				MKFSPath: "/mkfs", MKFSSHA256: h("6"), LoopReservationDir: "/locks", ReservationDir: "/reservation",
			},
		})
	}
	return cfg
}

func TestProductionEffectsDriveThroughWriterAPI(t *testing.T) {
	root := t.TempDir()
	cfg := prodTestConfig(root, "host-a")
	writer := &fakeLaneWriter{charges: map[string]string{}, superseded: map[string]string{}, reserved: map[string]admission.DirLaneReservation{}}
	alloc := &fakeAllocator{}
	demand := &fakeDemand{queued: []DemandItem{{GroupID: "88888888-8888-4888-8888-888888888888", RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 7001}}}
	fx, err := NewProductionEffects(cfg, writer, demand, alloc.run, nil)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := NewProvisioner(filepath.Join(root, "lanes"), fx, 3)
	if err != nil {
		t.Fatal(err)
	}
	report, err := prov.DriveDemand(context.Background(), cfg, demand)
	if err != nil {
		t.Fatal(err)
	}
	if report.Ready == nil || report.Ready.Host != "host-a" {
		t.Fatalf("DriveDemand ready = %v holds=%v, want host-a ready", report.Ready, report.Holds)
	}
	if writer.attachCalls != 1 {
		t.Fatalf("writer lane-attach calls = %d, want 1", writer.attachCalls)
	}
	if alloc.calls != 1 {
		t.Fatalf("allocator calls = %d, want 1", alloc.calls)
	}
	// A second drive is a no-op: the lane is ready and the cap is charged.
	report, err = prov.DriveDemand(context.Background(), cfg, demand)
	if err != nil {
		t.Fatal(err)
	}
	if report.Ready != nil {
		t.Fatalf("second drive displaced the live lane: %+v", *report.Ready)
	}
	if writer.attachCalls != 1 || alloc.calls != 1 {
		t.Fatalf("second drive reran effects: attach=%d alloc=%d", writer.attachCalls, alloc.calls)
	}
	if _, held := report.Holds["host-a"]; !held {
		t.Fatalf("expected the charged host to report a hold, got %v", report.Holds)
	}
}

// TestLaneProvisionProductionEntrySharedCapOneTurnover is the #916 production
// entry regression: shared cap 1, three queued jobs across two approved repos
// and two enrolled hosts, no replacement pre-staged. A runs; B waits; A's
// verified release frees the slot exactly once; A becomes ineligible; the
// next queued job starts on B automatically; B's release and A's renewed
// eligibility turn the third job back onto A with the exact-original
// supersede digest. Pause and drain hold new work without dropping charges.
func TestLaneProvisionProductionEntrySharedCapOneTurnover(t *testing.T) {
	root := t.TempDir()
	cfg := prodTestConfig(root, "host-a", "host-b")
	pauseFile := filepath.Join(root, "pause")
	drainFile := filepath.Join(root, "drain")
	cfg.PauseFile = pauseFile
	cfg.DrainFile = drainFile
	writer := &fakeLaneWriter{charges: map[string]string{}, superseded: map[string]string{}, reserved: map[string]admission.DirLaneReservation{}}
	alloc := &fakeAllocator{}
	demand := &fakeDemand{queued: []DemandItem{
		{GroupID: "88888888-8888-4888-8888-888888888888", RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 7001},
	}}
	var prov *Provisioner
	fx, err := NewProductionEffects(cfg, writer, demand, alloc.run, func(key LaneKey) (string, error) {
		if prov == nil {
			return "", ErrHeld
		}
		return prov.SealedAllocationDigest(key)
	})
	if err != nil {
		t.Fatal(err)
	}
	prov, err = NewProvisioner(filepath.Join(root, "lanes"), fx, 3)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Job 1: repo 101 starts on host A.
	report, err := prov.DriveDemand(ctx, cfg, demand)
	if err != nil || report.Ready == nil || report.Ready.Host != "host-a" {
		t.Fatalf("job 1: ready=%v err=%v", report.Ready, err)
	}
	keyA := *report.Ready
	if _, charged := writer.charges[cfg.Hosts[0].Allocation.GARMPoolID]; !charged {
		t.Fatal("job 1: host A charge missing after attach")
	}
	demand.queued = demand.queued[1:]
	// Job 2 (repo 102) queues behind the shared cap: B must NOT start while A
	// holds the only slot, even though B is eligible.
	demand.queued = append(demand.queued, DemandItem{GroupID: "88888888-8888-4888-8888-888888888888", RepositoryNumericID: 102, WorkflowDefinitionID: 9001, WorkflowJobID: 7001})
	report, err = prov.DriveDemand(ctx, cfg, demand)
	if err != nil {
		t.Fatal(err)
	}
	if report.Ready != nil {
		t.Fatalf("job 2 started while cap held: %+v", *report.Ready)
	}
	if writer.attachCalls != 1 {
		t.Fatalf("job 2 displaced the live lane: attach calls=%d", writer.attachCalls)
	}
	if _, charged := writer.charges[cfg.Hosts[1].Allocation.GARMPoolID]; charged {
		t.Fatal("job 2 occupied host B while the cap was held by A")
	}

	// Pause holds new lanes without dropping A's charge, then lifts; drain
	// does the same. An already-ready lane is untouched (pause stops NEW
	// work; it never displaces a live charge).
	pauseThenDrain := func(file string) {
		if err := os.WriteFile(file, []byte("hold\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		report, err := prov.DriveDemand(ctx, cfg, demand)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready != nil {
			t.Fatalf("new lane started while gated: %+v", *report.Ready)
		}
		if writer.attachCalls != 1 {
			t.Fatalf("gated drive ran effects: attach=%d", writer.attachCalls)
		}
		st, err := prov.Drive(ctx, keyA)
		if err != nil || !st.terminalReady() {
			t.Fatalf("gated drive disturbed the ready lane: %+v err=%v", st, err)
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	pauseThenDrain(pauseFile)
	pauseThenDrain(drainFile)

	// A settles and retires with verified proof: release evidence arrives,
	// and the seal frees the reservation without a second release.
	demand.released = []LaneKey{keyA}
	report, err = prov.DriveDemand(ctx, cfg, demand)
	if err != nil {
		t.Fatal(err)
	}
	demand.released = nil
	delete(writer.charges, cfg.Hosts[0].Allocation.GARMPoolID)
	digestA1, err := prov.PriorAllocationDigest(LaneKey{Controller: keyA.Controller, GroupID: keyA.GroupID, Host: keyA.Host, Epoch: 2})
	if err != nil || digestA1 == "" {
		t.Fatalf("host A epoch-1 digest = %q err=%v", digestA1, err)
	}

	// Host A becomes ineligible (onboarding marker withdrawn). Job 2 must
	// now start on host B automatically, with no pre-staged replacement.
	if err := os.Remove(filepath.Join(root, "onboarded-host-a")); err != nil {
		t.Fatal(err)
	}
	report, err = prov.DriveDemand(ctx, cfg, demand)
	if err != nil || report.Ready == nil || report.Ready.Host != "host-b" {
		t.Fatalf("job 2 on B: ready=%v holds=%v err=%v", report.Ready, report.Holds, err)
	}
	keyB := *report.Ready
	demand.queued = demand.queued[1:]

	// Job 3 (repo 101) queues behind B's live charge.
	demand.queued = append(demand.queued, DemandItem{GroupID: "88888888-8888-4888-8888-888888888888", RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 7001})
	report, err = prov.DriveDemand(ctx, cfg, demand)
	if err != nil {
		t.Fatal(err)
	}
	if report.Ready != nil {
		t.Fatalf("job 3 started while B held the cap: %+v", *report.Ready)
	}

	// B's verified release plus A's renewed eligibility turn job 3 on A's
	// second epoch, and the attach names A's exact original as superseded.
	demand.released = []LaneKey{keyB}
	if _, err := prov.DriveDemand(ctx, cfg, demand); err != nil {
		t.Fatal(err)
	}
	demand.released = nil
	delete(writer.charges, cfg.Hosts[1].Allocation.GARMPoolID)
	if err := os.WriteFile(filepath.Join(root, "onboarded-host-a"), []byte("onboarded\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err = prov.DriveDemand(ctx, cfg, demand)
	if err != nil || report.Ready == nil || report.Ready.Host != "host-a" || report.Ready.Epoch != 2 {
		t.Fatalf("job 3 on A epoch 2: ready=%+v holds=%v err=%v", report.Ready, report.Holds, err)
	}
	if got := writer.superseded[writer.charges[cfg.Hosts[0].Allocation.GARMPoolID]]; got != digestA1 {
		t.Fatalf("job 3 supersede = %q, want host A epoch-1 digest %q", got, digestA1)
	}
}

// TestProductionEffectsHoldClasses pins the classified hold mapping the
// operator surfaces: writer outage, allocation hold, attach refusal and
// missing demand each keep the charge classified.
func TestProductionEffectsHoldClasses(t *testing.T) {
	root := t.TempDir()
	cfg := prodTestConfig(root, "host-a")
	demand := &fakeDemand{queued: []DemandItem{{GroupID: "88888888-8888-4888-8888-888888888888", RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 7001}}}

	newFx := func(writer *fakeLaneWriter, alloc *fakeAllocator) *ProductionEffects {
		fx, err := NewProductionEffects(cfg, writer, demand, alloc.run, nil)
		if err != nil {
			t.Fatal(err)
		}
		return fx
	}
	key := LaneKey{Controller: "controller-a", GroupID: "88888888-8888-4888-8888-888888888888", Host: "host-a", Epoch: 1}

	// Writer planning outage.
	fx := newFx(&fakeLaneWriter{planningErr: errors.New("writer down"), reserved: map[string]admission.DirLaneReservation{}}, &fakeAllocator{})
	if _, err := fx.Reserve(context.Background(), key, key.id(), demand.queued[0]); Classify(err) != "authority_unavailable" {
		t.Fatalf("planning outage class = %q", Classify(err))
	}

	// Allocation phase hold propagates classified.
	fx = newFx(&fakeLaneWriter{charges: map[string]string{}, superseded: map[string]string{}, reserved: map[string]admission.DirLaneReservation{}}, &fakeAllocator{err: dircustody.ErrHeld})
	reserved, err := json.Marshal(map[string]any{
		"repository_numeric_id": 101, "workflow_definition_id": 9001, "workflow_job_id": 7001, "request_key": laneAllocationID(key), "pool": cfg.Hosts[0].Allocation.GARMPoolID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.Allocate(context.Background(), key, reserved); Classify(err) != "allocation_phase_hold" {
		t.Fatalf("allocate hold class = %q", Classify(err))
	}

	// Attach refusal.
	writer := &fakeLaneWriter{charges: map[string]string{}, superseded: map[string]string{}, reserved: map[string]admission.DirLaneReservation{}, blockAttach: true}
	fx = newFx(writer, &fakeAllocator{})
	if _, err := fx.Reserve(context.Background(), key, key.id(), demand.queued[0]); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(tier1writer.GuardedDirLaneAttachRequest{RequestKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.AttachRoute(context.Background(), key, nil, raw); Classify(err) != "lane_attach_refused" {
		t.Fatalf("attach refusal class = %q", Classify(err))
	}

	// Missing demand.
	empty := &fakeDemand{}
	fx, err = NewProductionEffects(cfg, writer, empty, (&fakeAllocator{}).run, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.Allocate(context.Background(), key, nil); Classify(err) != "reservation_identity_missing" {
		t.Fatalf("missing demand class = %q", Classify(err))
	}
}

// TestProductionConfigRejectsNonNumericAndIncomplete pins the strict wiring
// invariants: no onboarding marker, unpinned keys or unapproved repos.
func TestProductionConfigRejectsNonNumericAndIncomplete(t *testing.T) {
	root := t.TempDir()
	cfg := prodTestConfig(root, "host-a")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	bad := cfg
	bad.Hosts[0].OnboardedMarker = ""
	if err := bad.Validate(); err == nil {
		t.Fatal("config without onboarding marker accepted")
	}
	bad = cfg
	bad.Hosts[0].LeaseServerKeySHA256 = "not-hex"
	if err := bad.Validate(); err == nil {
		t.Fatal("config with unpinned lease key accepted")
	}
	bad = cfg
	bad.AllowedRepositories = map[string][]int64{"88888888-8888-4888-8888-888888888888": {999}}
	if err := bad.Validate(); err == nil {
		t.Fatal("config with unmapped repository accepted")
	}
	bad = cfg
	bad.Controller = ""
	if err := bad.Validate(); err == nil {
		t.Fatal("config without controller accepted")
	}
}

// TestDemandFileSourceStrictDecodes pins the production demand seam: strict
// JSON, positive numeric IDs, and rejected unknown fields.
func TestDemandFileSourceStrictDecodes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "demand.json")
	write := func(body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	src := DemandFileSource{Path: path}
	if _, err := src.Queued(context.Background()); err == nil {
		t.Fatal("missing demand file accepted")
	}
	write(`{"queued": [{"group_id": "88888888-8888-4888-8888-888888888888", "repository_numeric_id": 101, "workflow_definition_id": 9001, "workflow_job_id": 7001}], "released": []}`)
	queued, err := src.Queued(context.Background())
	if err != nil || len(queued) != 1 || queued[0].RepositoryNumericID != 101 {
		t.Fatalf("queued = %v err=%v", queued, err)
	}
	write(`{"queued": [{"group_id": "88888888-8888-4888-8888-888888888888", "repository_numeric_id": 0, "workflow_definition_id": 9001, "workflow_job_id": 7001}], "released": []}`)
	if _, err := src.Queued(context.Background()); err == nil {
		t.Fatal("non-positive repository ID accepted")
	}
	write(`{"queued": [], "released": [], "extra": true}`)
	if _, err := src.Queued(context.Background()); err == nil {
		t.Fatal("unknown demand field accepted")
	}
	write(`{"queued": [], "released": [{"controller": "c", "group_id": "g", "host": "h", "epoch": 1}]}`)
	released, err := src.Released(context.Background())
	if err != nil || len(released) != 1 {
		t.Fatalf("released = %v err=%v", released, err)
	}
}

// TestLaneProvisionTwoProvisionersContendOneSlot is the #916 production
// contention regression: two independent provisioners with separate
// journals drive the same writer for one shared group slot. Exactly one
// stages; the other waits on a classified hold; capacity becomes available
// only after the winner's verified release; restart and lost-ACK recovery
// never claim twice.
func TestLaneProvisionTwoProvisionersContendOneSlot(t *testing.T) {
	root := t.TempDir()
	// One provisioner per host, both driving the same writer and the same
	// shared group slot: host A's provisioner and host B's provisioner are
	// independent contenders with separate journals.
	cfgA := prodTestConfig(root, "host-a")
	cfgB := prodTestConfig(root, "host-b")
	group := "88888888-8888-4888-8888-888888888888"
	demand := &fakeDemand{queued: []DemandItem{{GroupID: group, RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 7001}}}

	newProvisioner := func(cfg ProductionConfig, name string) *Provisioner {
		fx, err := NewProductionEffects(cfg, sharedContentionWriter, demand, sharedContentionAlloc.run, nil)
		if err != nil {
			t.Fatal(err)
		}
		p, err := NewProvisioner(filepath.Join(root, "lanes-"+name), fx, 8)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Both provisioners drive concurrently; the writer admits one claim.
	sharedContentionWriter = &fakeLaneWriter{charges: map[string]string{}, superseded: map[string]string{}, reserved: map[string]admission.DirLaneReservation{}}
	sharedContentionAlloc = &fakeAllocator{}
	pa, pb := newProvisioner(cfgA, "a"), newProvisioner(cfgB, "b")
	type result struct {
		report DriveReport
		err    error
	}
	ra := make(chan result, 1)
	rb := make(chan result, 1)
	go func() { r, err := pa.DriveDemand(context.Background(), cfgA, demand); ra <- result{r, err} }()
	go func() { r, err := pb.DriveDemand(context.Background(), cfgB, demand); rb <- result{r, err} }()
	resA, resB := <-ra, <-rb
	readyCount := 0
	for _, r := range []result{resA, resB} {
		if r.err != nil && !errors.Is(r.err, ErrHeld) {
			t.Fatalf("drive err = %v", r.err)
		}
		if r.report.Ready != nil {
			readyCount++
		}
	}
	if readyCount != 1 {
		t.Fatalf("ready lanes = %d, want exactly 1 across both provisioners", readyCount)
	}
	if sharedContentionWriter.attachCalls != 1 || sharedContentionAlloc.calls != 1 {
		t.Fatalf("staging ran more than once: attach=%d alloc=%d", sharedContentionWriter.attachCalls, sharedContentionAlloc.calls)
	}
	active := 0
	for _, row := range sharedContentionWriter.reserved {
		if row.State == "reserved" {
			active++
		}
	}
	if active != 1 {
		t.Fatalf("active writer reservations = %d, want 1", active)
	}

	// The loser keeps a durable held lane; its journal survives a restart
	// (a new provisioner instance on the loser's root) and does not claim
	// again while the winner's charge is live.
	loserName, winnerKey := "a", LaneKey{}
	if resA.report.Ready == nil {
		loserName = "a"
		winnerKey = *resB.report.Ready
	} else {
		loserName = "b"
		winnerKey = *resA.report.Ready
	}
	winnerName := map[string]string{"a": "b", "b": "a"}[loserName]
	cfgFor := map[string]ProductionConfig{"a": cfgA, "b": cfgB}
	provs := map[string]*Provisioner{"a": pa, "b": pb}
	restarted := newProvisioner(cfgFor[loserName], loserName)
	if _, err := restarted.DriveDemand(context.Background(), cfgFor[loserName], demand); err != nil {
		t.Fatal(err)
	}
	if sharedContentionWriter.attachCalls != 1 || sharedContentionAlloc.calls != 1 {
		t.Fatalf("restart re-staged against the live charge: attach=%d alloc=%d", sharedContentionWriter.attachCalls, sharedContentionAlloc.calls)
	}

	// Verified release of the winner frees capacity: the winner's own
	// daemon processes the writer-verified release evidence (its journal
	// owns the lane), then the loser stages automatically without any
	// manual action.
	demand.released = []LaneKey{winnerKey}
	if _, err := provs[winnerName].DriveDemand(context.Background(), cfgFor[winnerName], demand); err != nil {
		t.Fatal(err)
	}
	demand.released = nil
	delete(sharedContentionWriter.charges, cfgA.Hosts[0].Allocation.GARMPoolID)
	delete(sharedContentionWriter.charges, cfgB.Hosts[0].Allocation.GARMPoolID)
	report, err := restarted.DriveDemand(context.Background(), cfgFor[loserName], demand)
	if err != nil {
		t.Fatal(err)
	}
	if report.Ready == nil {
		t.Fatalf("loser did not stage after verified release: holds=%v charges=%v reserved=%+v loser=%s", report.Holds, sharedContentionWriter.charges, sharedContentionWriter.reserved, loserName)
	}
	if sharedContentionWriter.attachCalls != 2 || sharedContentionAlloc.calls != 2 {
		t.Fatalf("staging count after turnover = attach=%d alloc=%d, want 2", sharedContentionWriter.attachCalls, sharedContentionAlloc.calls)
	}
}

var (
	sharedContentionWriter *fakeLaneWriter
	sharedContentionAlloc  *fakeAllocator
)

type fakeObserver struct {
	jobs []garmapi.QueuedJob
}

func (f *fakeObserver) Observe(ctx context.Context) (garmapi.DemandObservation, error) {
	return garmapi.DemandObservation{Jobs: f.jobs}, nil
}

type fakeRetained struct {
	released map[string]admission.DirLaneReservation
}

func (f *fakeRetained) ReadDirLaneStatus(ctx context.Context, req tier1writer.GuardedDirLaneStatusRequest) (admission.DirLaneReservation, error) {
	if row, ok := f.released[req.RequestKey]; ok {
		return row, nil
	}
	return admission.DirLaneReservation{}, errors.New("not released")
}

// TestLaneProvisionGarmDemandClosedLoop wires the production demand and
// release seam end to end: observed queued demand from GARM (no file edits),
// writer-verified retained release evidence (no raw job completion), two
// hosts sharing cap 1. A runs, B waits while evidence is missing or
// ambiguous, and B starts automatically once the writer-verified release for
// A's exact allocation appears; A ineligible sends the next job to B.
func TestLaneProvisionGarmDemandClosedLoop(t *testing.T) {
	root := t.TempDir()
	cfgA := prodTestConfig(root, "host-a")
	cfgB := prodTestConfig(root, "host-b")
	group := "88888888-8888-4888-8888-888888888888"
	garmRepo := cfgA.RepositoryIDs[101]
	observer := &fakeObserver{jobs: []garmapi.QueuedJob{{WorkflowJobID: 7001, RepositoryID: garmRepo, CandidatePoolIDs: []string{cfgA.Hosts[0].Allocation.GARMPoolID}}}}
	retained := &fakeRetained{released: map[string]admission.DirLaneReservation{}}
	writer := &fakeLaneWriter{charges: map[string]string{}, superseded: map[string]string{}, reserved: map[string]admission.DirLaneReservation{}}
	alloc := &fakeAllocator{}

	newProv := func(cfg ProductionConfig, name string) (*Provisioner, GarmDemandSource) {
		var p *Provisioner
		src := GarmDemandSource{
			Demand: observer, Planning: writer, Status: retained, GroupID: group,
			NumericByGarmRepo: map[string]int64{garmRepo: 101},
			Definitions: func(ctx context.Context, repo string, jobID int64) (int64, error) {
				return 9001, nil
			},
			ReadyLanes: func(ctx context.Context) ([]ReadyLaneBinding, error) {
				if p == nil {
					return nil, nil
				}
				return p.ReadyLaneBindings(ctx)
			},
		}
		fx, err := NewProductionEffects(cfg, writer, src, alloc.run, nil)
		if err != nil {
			t.Fatal(err)
		}
		p, err = NewProvisioner(filepath.Join(root, "lanes-"+name), fx, 8)
		if err != nil {
			t.Fatal(err)
		}
		return p, src
	}
	pa, srcA := newProv(cfgA, "a")
	pb, srcB := newProv(cfgB, "b")

	// Job 1: A stages from observed demand automatically.
	report, err := pa.DriveDemand(context.Background(), cfgA, srcA)
	if err != nil || report.Ready == nil || report.Ready.Host != "host-a" {
		t.Fatalf("job 1: ready=%v holds=%v err=%v", report.Ready, report.Holds, err)
	}
	// Job 2 queues (same observed job remains for the next slot).
	observer.jobs = append(observer.jobs, garmapi.QueuedJob{WorkflowJobID: 7002, RepositoryID: garmRepo, CandidatePoolIDs: []string{cfgB.Hosts[0].Allocation.GARMPoolID}})

	// Missing release evidence: B stays queued, A keeps its charge.
	if _, err := pb.DriveDemand(context.Background(), cfgB, srcB); err != nil {
		t.Fatal(err)
	}
	if writer.attachCalls != 1 {
		t.Fatalf("B staged without release evidence: attach=%d", writer.attachCalls)
	}

	// Ambiguous evidence (retained read fails) also keeps B queued.
	retained.released["bogus"] = admission.DirLaneReservation{State: "released"}
	if _, err := pb.DriveDemand(context.Background(), cfgB, srcB); err != nil {
		t.Fatal(err)
	}
	if writer.attachCalls != 1 {
		t.Fatalf("B staged on ambiguous evidence: attach=%d", writer.attachCalls)
	}

	// Writer-verified release for A's exact allocation: A seals, A becomes
	// ineligible, and B starts automatically with no manual staging.
	bindings, err := pa.ReadyLaneBindings(context.Background())
	if err != nil || len(bindings) != 1 {
		t.Fatalf("ready bindings = %v err=%v", bindings, err)
	}
	row := writer.reserved[bindings[0].Key.id()]
	row.State = "released"
	retained.released[bindings[0].RequestKey] = row
	if _, err := pa.DriveDemand(context.Background(), cfgA, srcA); err != nil {
		t.Fatal(err)
	}
	delete(writer.charges, cfgA.Hosts[0].Allocation.GARMPoolID)
	if err := os.Remove(filepath.Join(root, "onboarded-host-a")); err != nil {
		t.Fatal(err)
	}
	report, err = pb.DriveDemand(context.Background(), cfgB, srcB)
	if err != nil || report.Ready == nil || report.Ready.Host != "host-b" {
		t.Fatalf("job 2 on B: ready=%v holds=%v err=%v", report.Ready, report.Holds, err)
	}
	if writer.attachCalls != 2 || alloc.calls != 2 {
		t.Fatalf("staging counts = attach=%d alloc=%d, want 2", writer.attachCalls, alloc.calls)
	}
}

// TestLaneProvisionReservedIdentitySurvivesQueueChange proves the durable
// reservation binds the exact admitted work: when the queue is reordered or
// the original job disappears between phases and across restart, allocation
// resumes the reserved repository, workflow definition and job — or holds.
func TestLaneProvisionReservedIdentitySurvivesQueueChange(t *testing.T) {
	root := t.TempDir()
	cfg := prodTestConfig(root, "host-a")
	group := "88888888-8888-4888-8888-888888888888"
	itemA := DemandItem{GroupID: group, RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 7001}
	itemB := DemandItem{GroupID: group, RepositoryNumericID: 102, WorkflowDefinitionID: 9001, WorkflowJobID: 7002}
	demand := &fakeDemand{queued: []DemandItem{itemA}}
	writer := &fakeLaneWriter{charges: map[string]string{}, superseded: map[string]string{}, reserved: map[string]admission.DirLaneReservation{}}
	alloc := &fakeAllocator{failNext: 1}
	fx, err := NewProductionEffects(cfg, writer, demand, alloc.run, nil)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := NewProvisioner(filepath.Join(root, "lanes"), fx, 8)
	if err != nil {
		t.Fatal(err)
	}
	key := LaneKey{Controller: "controller-a", GroupID: group, Host: "host-a", Epoch: 1}

	// First drive reserves job A then fails inside allocation.
	if _, err := prov.Drive(context.Background(), key); !errors.Is(err, ErrHeld) {
		t.Fatalf("first drive err = %v, want held after allocate failure", err)
	}
	// The queue changes completely: job A disappears, job B arrives.
	demand.queued = []DemandItem{itemB}
	// Resume: the durable reserved identity (job A) drives allocation, not
	// the new queue head.
	if _, err := prov.Drive(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	if len(alloc.specs) != 2 {
		t.Fatalf("allocator calls = %d, want 2", len(alloc.specs))
	}
	if got := alloc.specs[1].RepositoryID; got != cfg.RepositoryIDs[101] {
		t.Fatalf("resumed allocation switched work: repository = %s, want reserved repo %s", got, cfg.RepositoryIDs[101])
	}
	if alloc.specs[0].AllocationID != alloc.specs[1].AllocationID {
		t.Fatal("resumed allocation changed the operation identity")
	}
}

type lostReserveReply struct {
	*fakeLaneWriter
	lost bool
}

func (w *lostReserveReply) ReserveDirLane(ctx context.Context, req tier1writer.GuardedDirLaneReserveRequest) (tier1writer.GuardedDirLaneReserveResponse, error) {
	out, err := w.fakeLaneWriter.ReserveDirLane(ctx, req)
	if err == nil && !w.lost {
		w.lost = true
		return tier1writer.GuardedDirLaneReserveResponse{}, errors.New("committed reply unavailable")
	}
	return out, err
}

func TestRecoverCommittedReservationAfterQueueEmpties(t *testing.T) {
	root := t.TempDir()
	cfg := prodTestConfig(root, "host-a")
	group := cfg.Hosts[0].Allocation.GroupID
	item := DemandItem{GroupID: group, RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 7001}
	demand := &fakeDemand{queued: []DemandItem{item}}
	writer := &lostReserveReply{fakeLaneWriter: &fakeLaneWriter{charges: map[string]string{}, reserved: map[string]admission.DirLaneReservation{}}}
	allocator := &fakeAllocator{}
	fx, err := NewProductionEffects(cfg, writer, demand, allocator.run, nil)
	if err != nil {
		t.Fatal(err)
	}
	reopen := func() *Provisioner {
		p, err := NewProvisioner(filepath.Join(root, "journal"), fx, 3)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	ctx := context.Background()
	report, err := reopen().DriveDemand(ctx, cfg, demand)
	if err != nil || report.Ready != nil || !writer.lost || len(writer.reserved) != 1 || allocator.calls != 0 {
		t.Fatalf("uncertain reserve: %+v %v", report, err)
	}
	demand.queued = nil
	report, err = reopen().DriveDemand(ctx, cfg, demand)
	if err != nil || report.Ready == nil || allocator.calls != 1 || len(writer.reserved) != 1 {
		t.Fatalf("restart: %+v %v", report, err)
	}
	row := writer.reserved[report.Ready.id()]
	if row.WorkflowJobID != item.WorkflowJobID || row.RequestKey != laneAllocationID(*report.Ready) || row.Pool != cfg.Hosts[0].Allocation.GARMPoolID {
		t.Fatalf("wrong reservation on replay: %+v", row)
	}
}

func TestHostSkipsUnapprovedAndUnmatchedDemand(t *testing.T) {
	root := t.TempDir()
	cfg := prodTestConfig(root, "host-a")
	host := cfg.Hosts[0]
	base := DemandItem{GroupID: host.Allocation.GroupID, RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 7001, CandidatePoolIDs: []string{host.Allocation.GARMPoolID}}
	denied := base
	denied.WorkflowDefinitionID++
	wrongPool := base
	wrongPool.CandidatePoolIDs = []string{"different-pool"}
	eligible := base
	eligible.WorkflowJobID++
	demand := &fakeDemand{queued: []DemandItem{denied, wrongPool, eligible}}
	fx, err := NewProductionEffects(cfg, &fakeLaneWriter{}, demand, (&fakeAllocator{}).run, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fx.SelectDemand(context.Background(), LaneKey{Controller: cfg.Controller, GroupID: base.GroupID, Host: host.Host, Epoch: 1})
	if err != nil || got.WorkflowJobID != eligible.WorkflowJobID {
		t.Fatalf("selected %+v: %v", got, err)
	}
}

func TestContentionDoesNotExhaustReserveBudget(t *testing.T) {
	root := t.TempDir()
	cfg := prodTestConfig(root, "host-a")
	group := cfg.Hosts[0].Allocation.GroupID
	demand := &fakeDemand{queued: []DemandItem{{GroupID: group, RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 7001}}}
	writer := &fakeLaneWriter{charges: map[string]string{}, reserved: map[string]admission.DirLaneReservation{}, reserveErr: admission.ErrDirLaneCapacityHeld}
	fx, err := NewProductionEffects(cfg, writer, demand, (&fakeAllocator{}).run, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProvisioner(filepath.Join(root, "journal"), fx, 1)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		report, err := p.DriveDemand(t.Context(), cfg, demand)
		if err != nil || report.Holds["host-a"] != "capacity_in_flight" {
			t.Fatalf("contention %d: %+v %v", i, report, err)
		}
	}
	writer.reserveErr = nil
	report, err := p.DriveDemand(t.Context(), cfg, demand)
	if err != nil || report.Ready == nil {
		t.Fatalf("headroom recovered: %+v %v", report, err)
	}
}

func TestAdditionalPoolKeepsPrimaryOperationIDsAndSelectsExactStockPool(t *testing.T) {
	root := t.TempDir()
	cfg := prodTestConfig(root, "same", "other")
	primary, secondary := cfg.Hosts[0], cfg.Hosts[1]
	secondary.Host = primary.Host
	secondary.Allocation.Host = primary.Host
	secondary.PoolScoped = true
	cfg.Hosts = []HostConfig{primary, secondary}
	if cfg.Validate() != nil {
		t.Fatal("two separately bound local pools denied")
	}
	group := primary.Allocation.GroupID
	first := primary.key(cfg.Controller, group)
	first.Epoch = 1
	second := secondary.key(cfg.Controller, group)
	second.Epoch = 1
	old := LaneKey{Controller: cfg.Controller, GroupID: group, Host: primary.Host, Epoch: 1}
	if first.id() != old.id() || first.dirID() != old.dirID() || second.id() == old.id() || second.dirID() == old.dirID() {
		t.Fatal("operation identity collision or upgrade changed id")
	}
	w := &fakeLaneWriter{reserved: map[string]admission.DirLaneReservation{}, charges: map[string]string{}, superseded: map[string]string{}}
	d := &fakeDemand{queued: []DemandItem{{GroupID: group, RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 451, CandidatePoolIDs: []string{secondary.Allocation.GARMPoolID}}}}
	a := &fakeAllocator{}
	fx, err := NewProductionEffects(cfg, w, d, a.run, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProvisioner(filepath.Join(root, "lanes"), fx, 3)
	if err != nil {
		t.Fatal(err)
	}
	report, err := p.DriveDemand(context.Background(), cfg, d)
	if err != nil || report.Ready == nil || *report.Ready != second || a.calls != 1 || a.specs[0].GARMPoolID != second.Pool {
		t.Fatalf("selected lane %#v %v", report, err)
	}
}

type changingPlanWriter struct {
	*fakeLaneWriter
	demand    *fakeDemand
	remaining int
	calls     int
}

func (w *changingPlanWriter) ReserveDirLane(ctx context.Context, req tier1writer.GuardedDirLaneReserveRequest) (tier1writer.GuardedDirLaneReserveResponse, error) {
	w.calls++
	if req.PlanningSequence != int64(w.calls) {
		return tier1writer.GuardedDirLaneReserveResponse{}, errors.New("stale demand reused")
	}
	if w.remaining > 0 {
		w.remaining--
		w.demand.queued[0].PlanningSequence++
		return tier1writer.GuardedDirLaneReserveResponse{}, admission.ErrBrokerConflict
	}
	return w.fakeLaneWriter.ReserveDirLane(ctx, req)
}

func TestLaneReplansAcrossSiblingMutationsAndBoundsContention(t *testing.T) {
	for _, conflicts := range []int{4, maxLaneReplans + 1} {
		root := t.TempDir()
		cfg := prodTestConfig(root, "host-a")
		demand := &fakeDemand{queued: []DemandItem{{GroupID: cfg.Hosts[0].Allocation.GroupID, RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 7001, PlanningSequence: 1}}}
		writer := &changingPlanWriter{fakeLaneWriter: &fakeLaneWriter{charges: map[string]string{}, reserved: map[string]admission.DirLaneReservation{}}, demand: demand, remaining: conflicts}
		fx, err := NewProductionEffects(cfg, writer, demand, (&fakeAllocator{}).run, nil)
		if err != nil {
			t.Fatal(err)
		}
		p, err := NewProvisioner(filepath.Join(root, "journal"), fx, 1)
		if err != nil {
			t.Fatal(err)
		}
		report, err := p.DriveDemand(t.Context(), cfg, demand)
		if err != nil {
			t.Fatal(err)
		}
		if conflicts > maxLaneReplans {
			if report.Ready != nil || report.Holds["host-a"] != "lane_plan_changed" || len(writer.reserved) != 0 || writer.calls != maxLaneReplans+1 {
				t.Fatalf("unbounded contention %+v calls=%d", report, writer.calls)
			}
			report, err = p.DriveDemand(t.Context(), cfg, demand)
		}
		if err != nil || report.Ready == nil || writer.calls != conflicts+1 || len(writer.reserved) != 1 {
			t.Fatalf("replanning %+v calls=%d err=%v", report, writer.calls, err)
		}
	}
}

func TestGenerationBoundEnrollmentRequiresBirthPolicy(t *testing.T) {
	cfg := prodTestConfig(t.TempDir(), "host-a")
	h := &cfg.Hosts[0]
	h.RequireGenerationPolicy = true
	if cfg.Validate() == nil {
		t.Fatal("generated policy mode accepted configured fallback")
	}
	h.ExclusionPolicySHA256 = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("generation-bound config rejected: %v", err)
	}
	e := &ProductionEffects{cfg: cfg}
	k := h.key(cfg.Controller, h.Allocation.GroupID)
	k.Epoch = 1
	res := stagedTestAllocation(h.Allocation)
	for _, invalid := range []string{"", "bad", string(bytes.Repeat([]byte("0"), 64))} {
		res.ExclusionPolicySHA256 = invalid
		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = e.EnrollGeneration(context.Background(), k, raw); err == nil {
			t.Fatal("unproven birth policy accepted")
		}
	}
	hash := sha256.Sum256([]byte("measured generation test witness"))
	res.ExclusionPolicySHA256 = hex.EncodeToString(hash[:])
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	delta, err := e.EnrollGeneration(context.Background(), k, raw)
	if err != nil {
		t.Fatal(err)
	}
	var req tier1writer.GuardedDirLaneAttachRequest
	if err := json.Unmarshal(delta, &req); err != nil || req.Route.ExclusionPolicySHA256 != res.ExclusionPolicySHA256 || req.Route.PolicyGeneration != h.PolicyGeneration {
		t.Fatalf("birth proof missing from attach: %v", err)
	}
}

func TestProductionConfigCommissionedCustodyRoute(t *testing.T) {
	cfg := prodTestConfig(t.TempDir(), "a")
	h := &cfg.Hosts[0]
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h.LeaseEndpoint = "https://172.31.254.1:9444"
	if cfg.Validate() == nil {
		t.Fatal("uncommissioned private route accepted")
	}
	h.CustodianPrivateAddress = "172.31.254.1:9444"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h.ReaderEndpoint = "https://172.31.254.2:9444"
	if cfg.Validate() == nil {
		t.Fatal("private reader route differs from commissioning")
	}
	h.ReaderEndpoint = h.LeaseEndpoint
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSiblingSealPreservesLaneHold(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		root := laneRoot(t)
		cfg := prodTestConfig(root, "host", "host")
		for i := range cfg.Hosts {
			cfg.Hosts[i].PoolScoped = true
		}
		p, err := NewProvisioner(root, newFakeEffects(), 3)
		if err != nil {
			t.Fatal(err)
		}
		first := cfg.Hosts[0].key(cfg.Controller, cfg.Hosts[0].Allocation.GroupID)
		second := cfg.Hosts[1].key(cfg.Controller, cfg.Hosts[1].Allocation.GroupID)
		first.Epoch, second.Epoch = 1, 1
		if _, err = p.Drive(t.Context(), second); err != nil {
			t.Fatal(err)
		}
		released := []LaneKey{first, second}
		if reverse {
			released[0], released[1] = released[1], released[0]
		}
		report, e := p.DriveDemand(t.Context(), cfg, &fakeDemand{released: released})
		if e != nil || len(report.LaneHolds) != 1 || report.LaneHolds[0] != (LaneHold{first, "seal_failed"}) || report.Holds["host"] != "seal_failed" {
			t.Fatal(report, e)
		}
	}
}

type stockObservation struct{ garmapi.DemandObservation }

func (s stockObservation) Observe(context.Context) (garmapi.DemandObservation, error) {
	return s.DemandObservation, nil
}
func TestExpiredOrIncompleteObservationCannotProducePartialDemand(t *testing.T) {
	obs := stockObservation{garmapi.DemandObservation{StartedAt: time.Now().Add(-2 * time.Minute), Jobs: []garmapi.QueuedJob{
		{RepositoryID: "repo", WorkflowJobID: 1, CandidatePoolIDs: []string{"p"}},
		{RepositoryID: "repo", WorkflowJobID: 2, CandidatePoolIDs: []string{"p"}},
	}}}
	calls := 0
	source := GarmDemandSource{GroupID: "g", Demand: obs, NumericByGarmRepo: map[string]int64{"repo": 1}, Definitions: func(ctx context.Context, repo string, id int64) (int64, error) {
		calls++
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("no observation deadline")
		}
		if id == 2 {
			return 0, ErrHeld
		}
		return 99, nil
	}}
	if jobs, e := source.Queued(t.Context()); len(jobs) != 0 || Classify(e) != "workflow_lookup_deadline" || calls != 0 {
		t.Fatal(jobs, e, calls)
	}
	obs.StartedAt = time.Now()
	source.Demand = obs
	if jobs, e := source.Queued(t.Context()); len(jobs) != 0 || Classify(e) != "workflow_lookup_unavailable" || calls != 2 {
		t.Fatal(jobs, e, calls)
	}
}
