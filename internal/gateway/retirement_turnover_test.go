package gateway

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmprotocol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	common "github.com/cloudbase/garm-provider-common/params"
)

// gatewayFixtureObserver is a TEST-ONLY admission.GuardedIncusRetirementObserver
// fixture: it returns canned fact groups with call-time observation stamps so
// the wired provider path can be exercised end to end offline. It is a fixture,
// not proof of any stock GARM/Incus capability; no production wiring installs
// an observer.
type gatewayFixtureObserver struct {
	settlement admission.SlotReuseSettlement
	teardown   admission.SlotReuseTeardown
	fence      admission.SlotReuseFence
	stale      bool
	err        error
}

func (o gatewayFixtureObserver) at() time.Time {
	if o.stale {
		return time.Now().UTC().Add(-11 * time.Minute)
	}
	return time.Now().UTC()
}

func (o gatewayFixtureObserver) ObserveGuardedIncusSettlement(context.Context, admission.SlotReuseIdentity) (admission.SlotReuseSettlement, error) {
	o.settlement.ObservedAt = o.at()
	return o.settlement, o.err
}

func (o gatewayFixtureObserver) ObserveGuardedIncusTeardown(context.Context, admission.SlotReuseIdentity) (admission.SlotReuseTeardown, error) {
	o.teardown.ObservedAt = o.at()
	return o.teardown, o.err
}

func (o gatewayFixtureObserver) ObserveGuardedIncusFence(context.Context, admission.SlotReuseIdentity, int64) (admission.SlotReuseFence, error) {
	o.fence.ObservedAt = o.at()
	return o.fence, o.err
}

// completeGatewayObserver is the FIXTURE-ONLY complete evidence set: every
// boundary flag true. Presenting it through the wired path shows what the
// release-once transaction does after a future qualified observer exists; it
// does not qualify any real evidence source.
func completeGatewayObserver() gatewayFixtureObserver {
	return gatewayFixtureObserver{
		settlement: admission.SlotReuseSettlement{JobTerminal: true, PostJobFinished: true, AssignmentClosed: true, StartRetryClosed: true},
		teardown:   admission.SlotReuseTeardown{InstanceAbsent: true, StorageReleased: true, ProcessesSettled: true},
		fence:      admission.SlotReuseFence{WriterFenced: true},
	}
}

// retirementTurnoverFixture is two runner pools (two repositories) sharing a
// global cap of one runner, with the trusted retirement source wired.
type retirementTurnoverFixture struct {
	facade   *Facade
	store    *admission.SQLiteStore
	fake     *testsupport.FakeIncus
	source   *RetirementSource
	observer admission.GuardedIncusRetirementObserver
	config   admission.Config
	policies map[string]PoolPolicy
	path     string
}

func newRetirementTurnoverFixture(t *testing.T, observer admission.GuardedIncusRetirementObserver) *retirementTurnoverFixture {
	t.Helper()
	budget := admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}
	config := admission.Config{
		Global: admission.Resources{CPU: 4000, RAM: 8192, Runners: 1},
		Hosts:  map[string]admission.Host{"host-a": {Budget: budget, Mode: "enabled", ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{
			"pool-a": {Budget: budget, Hosts: []string{"host-a"}},
			"pool-b": {Budget: budget, Hosts: []string{"host-a"}},
		},
		MaxObservationAge: time.Minute,
	}
	path := filepath.Join(t.TempDir(), "ledger.db")
	store, err := admission.OpenSQLite(path, config)
	if err != nil {
		t.Fatal(err)
	}
	fake := testsupport.NewFakeIncus(t, "turnover-daemon")
	policy := PoolPolicy{Host: "host-a", CPU: 1000, RAM: 1024, Flavor: "bounded-small", Image: "pinned-linux", Fingerprint: strings.Repeat("a", 64), Profiles: []string{"runner-base"}, Type: "container", Arch: common.Amd64}
	policies := map[string]PoolPolicy{"pool-a": policy, "pool-b": policy}
	fx := &retirementTurnoverFixture{store: store, fake: fake, observer: observer, config: config, policies: policies, path: path}
	t.Cleanup(func() { _ = fx.store.Close() })
	fx.facade, fx.source = fx.wire(t, store)
	if err := fx.facade.Reconcile(context.Background(), garmRows{}); err != nil {
		t.Fatal(err)
	}
	return fx
}

func (fx *retirementTurnoverFixture) wire(t *testing.T, store *admission.SQLiteStore) (*Facade, *RetirementSource) {
	t.Helper()
	f, err := New(context.Background(), store, "controller-a", fx.policies, map[string]Backend{"host-a": fx.fake.Client})
	if err != nil {
		t.Fatal(err)
	}
	source, err := NewRetirementSourceWithObserver(store, []string{"pool-a", "pool-b"}, fx.observer)
	if err != nil {
		t.Fatal(err)
	}
	f.SetRetirementSource(source)
	return f, source
}

// reopen simulates a controller restart against the same database.
func (fx *retirementTurnoverFixture) reopen(t *testing.T) {
	t.Helper()
	if err := fx.store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := admission.OpenSQLite(fx.path, fx.config)
	if err != nil {
		t.Fatal(err)
	}
	fx.store = store
	fx.facade, fx.source = fx.wire(t, store)
}

func (fx *retirementTurnoverFixture) request(pool, name string) admission.Request {
	return admission.Request{Key: key("controller-a", pool, name), Pool: pool, Host: "host-a", Resources: admission.Resources{CPU: 1000, RAM: 1024, Runners: 1}}
}

func (fx *retirementTurnoverFixture) admitAndCreate(t *testing.T, name, pool string) {
	t.Helper()
	preflight(t, fx.facade, name, pool)
	if _, err := fx.facade.Create(context.Background(), bootstrap(name, pool)); err != nil {
		t.Fatal(err)
	}
}

func (fx *retirementTurnoverFixture) admitDeferred(t *testing.T, name, pool string) {
	t.Helper()
	request := garmprotocol.Request{Protocol: garmprotocol.Version, Name: name, PoolID: pool}
	exit, data, err := fx.facade.Admit(context.Background(), request)
	if err != nil || exit != garmprotocol.DeferredExitCode {
		t.Fatalf("queued job must stay deferred at the shared cap: exit=%d %s %v", exit, data, err)
	}
}

// linkViaFacadeReconcile links the charged row through the production gateway
// reconciliation, keyed by the observed name.
func (fx *retirementTurnoverFixture) linkViaFacadeReconcile(t *testing.T, name, pool string) {
	t.Helper()
	rows := garmRows{{Name: name, ProviderID: name, PoolID: pool, State: "running", Idle: true}}
	if err := fx.facade.Reconcile(context.Background(), rows); err != nil {
		t.Fatal(err)
	}
}

// arrangeOriginalIncarnationCharge re-keys the charged row to the scoped
// original-incarnation identity through the store's public reconciliation API,
// the shape a qualified inventory producer must record before any release can
// commit. The production gateway reconciliation still keys rows by name, so
// this arrangement is part of the FIXTURE, not a qualified production input.
func (fx *retirementTurnoverFixture) arrangeOriginalIncarnationCharge(t *testing.T, req admission.Request, name string) {
	t.Helper()
	ctx := context.Background()
	if _, err := fx.store.RequestRetirement(ctx, req); err != nil {
		t.Fatal(err)
	}
	attested, err := fx.store.AttestGuardedIncusRetirement(ctx, req, admission.GuardedIncusRetirementScope{OneJobEphemeral: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fx.reconcileIncarnationRow(t, req, name, attested.Identity.ResourceID, "idle")
	if _, err := fx.store.MarkDeleting(ctx, req); err != nil {
		t.Fatal(err)
	}
	fx.reconcileIncarnationRow(t, req, name, attested.Identity.ResourceID, "deleting")
}

func (fx *retirementTurnoverFixture) reconcileIncarnationRow(t *testing.T, req admission.Request, name, resourceID, state string) {
	t.Helper()
	if err := fx.reconcileIncarnationRowErr(t, req, name, resourceID, state); err != nil {
		t.Fatal(err)
	}
}

func (fx *retirementTurnoverFixture) reconcileIncarnationRowErr(t *testing.T, req admission.Request, name, resourceID, state string) error {
	t.Helper()
	ctx := context.Background()
	fence, err := fx.store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	instances, err := fx.fake.Client.Instances(incusapi.WithInventoryFence(ctx, fence.Nonce))
	if err != nil {
		t.Fatal(err)
	}
	var listed incusapi.ListedInstanceIdentity
	found := false
	for _, instance := range instances {
		if instance.Name == name {
			listed, found = instance.ListedIdentity, true
		}
	}
	if !found {
		t.Fatalf("fixture instance %q not listed", name)
	}
	row := admission.InventoryResource{ID: resourceID, Host: req.Host, Pool: req.Pool, ReservationKey: req.Key, Resources: req.Resources, State: state}.WithListedIdentity(listed)
	snapshot := admission.InventorySnapshot{
		Hosts:     []admission.HostObservation{{Host: req.Host, ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}},
		Resources: []admission.InventoryResource{row},
	}
	return fx.store.CompleteReconciliation(ctx, fence, snapshot)
}

func (fx *retirementTurnoverFixture) assertCharged(t *testing.T, want int64) {
	t.Helper()
	if charged := chargedRunners(t, fx.store); charged != want {
		t.Fatalf("charged runners %d, want %d", charged, want)
	}
}

func (fx *retirementTurnoverFixture) assertNoTombstone(t *testing.T, key string) {
	t.Helper()
	if _, err := fx.store.LookupRelease(context.Background(), key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unexpected release tombstone: %v", err)
	}
}

// The cap-of-one two-repository turnover through the wired provider path:
// repo B's queued job stays behind the shared cap while repo A is charged; once
// A's original retirement is proven (FIXTURE observer) and committed, B claims
// exactly one slot, and replaying A's release grants no extra capacity.
func TestProviderPathRetirementTurnoverAtCapOne(t *testing.T) {
	ctx := context.Background()
	fx := newRetirementTurnoverFixture(t, completeGatewayObserver())
	reqA := fx.request("pool-a", "runner-a")

	// Repo A's runner charges the single shared slot; repo B's queued job
	// cannot claim it while A is charged.
	fx.admitAndCreate(t, "runner-a", "pool-a")
	fx.assertCharged(t, 1)
	fx.admitDeferred(t, "runner-b", "pool-b")

	// The qualified-reconciler charge shape is arranged as fixture input.
	fx.arrangeOriginalIncarnationCharge(t, reqA, "runner-a")

	// A's original retirement is proven (fixture) and committed through the
	// wired provider path; no destructive backend call is ever issued.
	receipt, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-a")
	if err != nil || receipt.Outcome != DeletionReleased || receipt.ReleasedAt.IsZero() {
		t.Fatalf("verified retirement did not release: %+v %v", receipt, err)
	}
	fx.assertCharged(t, 0)
	if fx.fake.Deletes.Load() != 0 || fx.fake.DeletePolls.Load() != 0 {
		t.Fatal("release issued a backend delete")
	}

	// B's already-queued job claims exactly one slot.
	fx.admitAndCreate(t, "runner-b", "pool-b")
	fx.assertCharged(t, 1)

	// A historical release is not a qualified provider acknowledgement.
	replay, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-a")
	if !errors.Is(err, ErrUnavailable) || replay.Outcome != "" {
		t.Fatalf("historical release must hold at the provider boundary: %+v %v", replay, err)
	}
	fx.assertCharged(t, 1)
	fx.admitDeferred(t, "runner-c", "pool-b")
}

// A committed tombstone survives restart without becoming a provider
// acknowledgement; a held retirement stays charged across restart.
func TestProviderPathRetirementRestartKeepsCommittedOutcome(t *testing.T) {
	ctx := context.Background()
	t.Run("committed accounting survives restart without a provider acknowledgement", func(t *testing.T) {
		fx := newRetirementTurnoverFixture(t, completeGatewayObserver())
		reqA := fx.request("pool-a", "runner-a")
		fx.admitAndCreate(t, "runner-a", "pool-a")
		fx.arrangeOriginalIncarnationCharge(t, reqA, "runner-a")
		receipt, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-a")
		if err != nil || receipt.Outcome != DeletionReleased {
			t.Fatalf("verified retirement did not release: %+v %v", receipt, err)
		}
		fx.reopen(t)
		replay, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-a")
		if !errors.Is(err, ErrUnavailable) || replay.Outcome != "" {
			t.Fatalf("restart acknowledged historical release: %+v %v", replay, err)
		}
		prior, err := fx.store.LookupRelease(ctx, reqA.Key)
		if err != nil || prior.Request != reqA || !prior.ReleasedAt.Equal(receipt.ReleasedAt) {
			t.Fatalf("restart lost the accounting tombstone: %+v %v", prior, err)
		}
		fx.assertCharged(t, 0)
		// The freed slot is claimable exactly once after the restart.
		fx.admitAndCreate(t, "runner-b", "pool-b")
		fx.assertCharged(t, 1)
		fx.admitDeferred(t, "runner-c", "pool-b")
	})
	t.Run("held retirement stays charged after restart", func(t *testing.T) {
		fx := newRetirementTurnoverFixture(t, nil)
		fx.admitAndCreate(t, "runner-a", "pool-a")
		fx.linkViaFacadeReconcile(t, "runner-a", "pool-a")
		if _, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-a"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("production wiring must hold: %v", err)
		}
		fx.reopen(t)
		if _, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-a"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("held retirement must survive restart: %v", err)
		}
		fx.assertCharged(t, 1)
		fx.assertNoTombstone(t, key("controller-a", "pool-a", "runner-a"))
		fx.admitDeferred(t, "runner-b", "pool-b")
	})
}

// A lost or ambiguous release reply never credits twice: duplicate delivery of
// the same retirement, sequential or concurrent, commits exactly one release.
func TestProviderPathRetirementDuplicateDeliveryReleasesOnce(t *testing.T) {
	ctx := context.Background()
	fx := newRetirementTurnoverFixture(t, completeGatewayObserver())
	reqA := fx.request("pool-a", "runner-a")
	fx.admitAndCreate(t, "runner-a", "pool-a")
	fx.arrangeOriginalIncarnationCharge(t, reqA, "runner-a")

	// Duplicate delivery after a lost reply: the first response is discarded.
	// The retry stays held at the provider boundary, with no second credit.
	first, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-a")
	if err != nil || first.Outcome != DeletionReleased {
		t.Fatalf("verified retirement did not release: %+v %v", first, err)
	}
	second, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-a")
	if !errors.Is(err, ErrUnavailable) || second.Outcome != "" {
		t.Fatalf("lost reply retry must remain held: %+v %v", second, err)
	}
	// The default-off path does not acknowledge the same fixture release.
	source := fx.facade.retirement
	fx.facade.SetRetirementSource(nil)
	legacy, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-a")
	if !errors.Is(err, ErrNotFound) || legacy.Outcome != "" {
		t.Fatalf("default delete acknowledged historical release: %+v %v", legacy, err)
	}
	fx.facade.SetRetirementSource(source)
	fx.assertCharged(t, 0)

	// Concurrent duplicate delivery for a second runner: exactly one release
	// commits; every other delivery stays held and none moves accounting twice.
	fx.admitAndCreate(t, "runner-b", "pool-b")
	reqB := fx.request("pool-b", "runner-b")
	fx.arrangeOriginalIncarnationCharge(t, reqB, "runner-b")
	outcomes := make([]DeletionOutcome, 4)
	errs := make([]error, 4)
	var wg sync.WaitGroup
	for i := range outcomes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			receipt, err := fx.facade.Delete(ctx, "controller-a", "pool-b", "runner-b")
			outcomes[i], errs[i] = receipt.Outcome, err
		}()
	}
	wg.Wait()
	released := 0
	for i := range outcomes {
		switch {
		case errs[i] == nil && outcomes[i] == DeletionReleased:
			released++
		case errors.Is(errs[i], ErrUnavailable) && outcomes[i] == "":
		default:
			t.Fatalf("unexpected duplicate delivery outcome %+v %v", outcomes[i], errs[i])
		}
	}
	if released != 1 {
		t.Fatalf("duplicate delivery committed %d releases", released)
	}
	fx.assertCharged(t, 0)
	final, err := fx.facade.Delete(ctx, "controller-a", "pool-b", "runner-b")
	if !errors.Is(err, ErrUnavailable) || final.Outcome != "" {
		t.Fatalf("settled duplicate must not acknowledge the shared tombstone: %+v %v", final, err)
	}
	if prior, err := fx.store.LookupRelease(ctx, reqB.Key); err != nil || prior.Request != reqB {
		t.Fatalf("duplicate delivery lost the accounting tombstone: %+v %v", prior, err)
	}
	fx.assertCharged(t, 0)
}

// Missing or stale evidence for each gate holds the charge through the wired
// provider path with the exact outstanding boundary reported.
func TestProviderPathRetirementHoldsPerGate(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		mutate func(*gatewayFixtureObserver)
		status admission.SlotReuseStatus
	}{
		{"job not terminal", func(o *gatewayFixtureObserver) { o.settlement.JobTerminal = false }, admission.SlotReuseAwaitingJobSettlement},
		{"post-job unfinished", func(o *gatewayFixtureObserver) { o.settlement.PostJobFinished = false }, admission.SlotReuseAwaitingJobSettlement},
		{"assignment not closed", func(o *gatewayFixtureObserver) { o.settlement.AssignmentClosed = false }, admission.SlotReuseAwaitingJobSettlement},
		{"start retry not closed", func(o *gatewayFixtureObserver) { o.settlement.StartRetryClosed = false }, admission.SlotReuseAwaitingJobSettlement},
		{"original instance present", func(o *gatewayFixtureObserver) { o.teardown.InstanceAbsent = false }, admission.SlotReuseAwaitingTeardownEvidence},
		{"processes unsettled", func(o *gatewayFixtureObserver) { o.teardown.ProcessesSettled = false }, admission.SlotReuseAwaitingTeardownEvidence},
		{"storage unreclaimed", func(o *gatewayFixtureObserver) { o.teardown.StorageReleased = false }, admission.SlotReuseAwaitingStorageEvidence},
		{"writer unfenced", func(o *gatewayFixtureObserver) { o.fence.WriterFenced = false }, admission.SlotReuseFenceUnproven},
		{"stale evidence", func(o *gatewayFixtureObserver) { o.stale = true }, admission.SlotReuseStaleOrConflictingEvidence},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observer := completeGatewayObserver()
			tc.mutate(&observer)
			fx := newRetirementTurnoverFixture(t, observer)
			fx.admitAndCreate(t, "runner-a", "pool-a")
			fx.linkViaFacadeReconcile(t, "runner-a", "pool-a")
			if _, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-a"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("incomplete evidence must hold: %v", err)
			}
			fx.assertCharged(t, 1)
			fx.assertNoTombstone(t, key("controller-a", "pool-a", "runner-a"))
			if fx.fake.Deletes.Load() != 0 {
				t.Fatal("held retirement touched the backend")
			}
			verdict, err := fx.source.RetirementStatus(ctx, fx.request("pool-a", "runner-a"))
			if err != nil || verdict.Status != tc.status {
				t.Fatalf("outstanding boundary %+v %v, want %s", verdict, err, tc.status)
			}
		})
	}

	t.Run("observer failure holds", func(t *testing.T) {
		observer := completeGatewayObserver()
		observer.err = errors.New("fixture observation unavailable")
		fx := newRetirementTurnoverFixture(t, observer)
		fx.admitAndCreate(t, "runner-a", "pool-a")
		fx.linkViaFacadeReconcile(t, "runner-a", "pool-a")
		if _, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-a"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("observer failure must hold: %v", err)
		}
		fx.assertCharged(t, 1)
		fx.assertNoTombstone(t, key("controller-a", "pool-a", "runner-a"))
	})
}

// Even a complete observer can never release a same-name replacement: when the
// reconciled incarnation drifts from the original subject, the incarnation
// guard holds the charge.
func TestProviderPathRetirementReplacementNeverReleases(t *testing.T) {
	ctx := context.Background()
	fx := newRetirementTurnoverFixture(t, completeGatewayObserver())
	reqA := fx.request("pool-a", "runner-a")
	fx.admitAndCreate(t, "runner-a", "pool-a")
	fx.arrangeOriginalIncarnationCharge(t, reqA, "runner-a")

	// The instance at the name is replaced (delete/recreate): reconciliation
	// records the incarnation conflict and keeps the barrier closed.
	fx.fake.SetIncarnationDrift(true)
	if err := fx.reconcileIncarnationRowErr(t, reqA, "runner-a", mustAttestedResourceID(t, fx, reqA), "deleting"); !errors.Is(err, admission.ErrReconciliation) {
		t.Fatalf("drifted incarnation must close the barrier: %v", err)
	}

	if _, err := fx.facade.Delete(ctx, "controller-a", "pool-a", "runner-a"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("same-name replacement must hold: %v", err)
	}
	fx.assertCharged(t, 1)
	fx.assertNoTombstone(t, key("controller-a", "pool-a", "runner-a"))
	if fx.fake.Deletes.Load() != 0 {
		t.Fatal("replacement release touched the backend")
	}
}

func mustAttestedResourceID(t *testing.T, fx *retirementTurnoverFixture, req admission.Request) string {
	t.Helper()
	attested, err := fx.store.AttestGuardedIncusRetirement(context.Background(), req, admission.GuardedIncusRetirementScope{OneJobEphemeral: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return attested.Identity.ResourceID
}
