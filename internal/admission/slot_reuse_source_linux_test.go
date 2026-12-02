package admission

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"
	"time"
)

// The trusted source binds the original creation incarnation and feeds the
// release-once transaction, which holds the full charge with the precise
// outstanding gate. It never releases from an incomplete evidence set.
func TestAttestGuardedIncusRetirementBindsIncarnationAndHolds(t *testing.T) {
	ctx := context.Background()
	f := retirementFixture(t)
	if _, err := f.store.RequestRetirement(ctx, f.request); err != nil {
		t.Fatal(err)
	}
	subject := f.observe(t).Record().Identity.Subject

	// Without the one-job-ephemeral declaration the runner class is out of scope.
	outOfScope, err := f.store.AttestGuardedIncusRetirement(ctx, f.request, GuardedIncusRetirementScope{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := ClassifySlotReuse(f.request, outOfScope, f.store.now().UTC()); v.Status != SlotReuseUnsupportedSource || v.Detail != "runner_class_out_of_scope" {
		t.Fatalf("undeclared runner class must be out of scope: %+v", v)
	}

	evidence, err := f.store.AttestGuardedIncusRetirement(ctx, f.request, GuardedIncusRetirementScope{OneJobEphemeral: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The identity is the ORIGINAL creation incarnation, never the current name.
	if evidence.Identity.Instance != subject.UUID || evidence.Identity.Generation != subject.Generation ||
		evidence.Identity.Daemon != subject.BackendKeyFingerprint || evidence.Identity.Project != subject.ScopeFingerprint ||
		evidence.Identity.Route != subject.OriginFingerprint || evidence.Identity.Controller != subject.ControllerID ||
		evidence.Identity.RequestKey != f.request.Key || evidence.Identity.ResourceID != slotReuseResourceID(evidence.Identity) {
		t.Fatalf("identity not bound to the original incarnation: %+v", evidence.Identity)
	}
	if evidence.Identity.Source != SlotReuseSourceGuardedIncus || !qualifiedSlotReuseSources[SlotReuseSourceGuardedIncus] {
		t.Fatal("production class not registered or stamped")
	}
	// With the declaration the precise outstanding gate is job settlement.
	if v := ClassifySlotReuse(f.request, evidence, f.store.now().UTC()); v.Status != SlotReuseAwaitingJobSettlement {
		t.Fatalf("declared runner class must hold at job settlement: %+v", v)
	}

	before := sqliteSnapshot(t, f.store)
	if _, err := f.store.ReleaseRetiredSlot(ctx, f.request, evidence); !errors.Is(err, ErrSlotReuseEvidence) {
		t.Fatalf("incomplete attested evidence must hold: %v", err)
	}
	after := sqliteSnapshot(t, f.store)
	if !reflect.DeepEqual(before.Allocated, after.Allocated) || !reflect.DeepEqual(before.Reservations, after.Reservations) {
		t.Fatal("held release moved accounting")
	}
	if _, err := f.store.LookupRelease(ctx, f.request.Key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("held release wrote a tombstone")
	}
}

// A caller-constructed assertion of the production class carries no attestation
// and must classify as unsupported_source; it can never release the stock scope.
func TestGuardedIncusProductionClassRejectsUnattestedAssertion(t *testing.T) {
	ctx := context.Background()
	f := retirementFixture(t)
	if _, err := f.store.RequestRetirement(ctx, f.request); err != nil {
		t.Fatal(err)
	}
	attested, err := f.store.AttestGuardedIncusRetirement(ctx, f.request, GuardedIncusRetirementScope{OneJobEphemeral: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := f.store.now().UTC()

	// A structurally identical forgery with every fact group forced true, but no
	// attestation, is refused before any boundary is even evaluated.
	forged := attested
	forged.Settlement.JobTerminal, forged.Settlement.PostJobFinished = true, true
	forged.Settlement.AssignmentClosed, forged.Settlement.StartRetryClosed = true, true
	forged.Teardown.InstanceAbsent, forged.Teardown.StorageReleased, forged.Teardown.ProcessesSettled = true, true, true
	forged.Fence.WriterFenced = true
	if v := ClassifySlotReuse(f.request, forged, now); v.Status != SlotReuseUnsupportedSource || v.Detail != "production_source_unattested" {
		t.Fatalf("unattested production assertion must be refused: %+v", v)
	}
	if _, err := f.store.ReleaseRetiredSlot(ctx, f.request, forged); !errors.Is(err, ErrSlotReuseEvidence) {
		t.Fatalf("forged production evidence released: %v", err)
	}
	if _, err := f.store.LookupRelease(ctx, f.request.Key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("forged evidence wrote a tombstone")
	}

	// Mutating the attested identity breaks the digest binding and is refused.
	mutated := attested
	mutated.Identity.Generation = evidenceOtherGeneration
	mutated.Identity.ResourceID = slotReuseResourceID(mutated.Identity)
	if v := ClassifySlotReuse(f.request, mutated, now); v.Status != SlotReuseUnsupportedSource || v.Detail != "production_source_unattested" {
		t.Fatalf("mutated attested identity must be refused: %+v", v)
	}
}

// Attestation refuses an unknown, mismatched or already-released identity; a
// same-name replacement is never re-attested from a historical intent.
func TestAttestGuardedIncusRetirementRefusesUnknownAndReleased(t *testing.T) {
	ctx := context.Background()
	f := retirementFixture(t)
	if _, err := f.store.AttestGuardedIncusRetirement(ctx, f.request, GuardedIncusRetirementScope{}, nil); err == nil {
		t.Fatal("attested without a durable retirement intent")
	}
	if _, err := f.store.RequestRetirement(ctx, f.request); err != nil {
		t.Fatal(err)
	}
	wrong := f.request
	wrong.Resources.RAM++
	if _, err := f.store.AttestGuardedIncusRetirement(ctx, wrong, GuardedIncusRetirementScope{}, nil); err == nil {
		t.Fatal("attested a rebound request")
	}
}

// fixtureRetirementObserver is a TEST-ONLY observer: it returns canned fact
// groups so the attestation seam can be exercised offline. It is not evidence
// of any real stock GARM/Incus capability.
type fixtureRetirementObserver struct {
	settlement SlotReuseSettlement
	teardown   SlotReuseTeardown
	fence      SlotReuseFence
	stampNow   bool
	err        error
	calls      *[]string
}

func (o fixtureRetirementObserver) ObserveGuardedIncusSettlement(_ context.Context, _ SlotReuseIdentity) (SlotReuseSettlement, error) {
	if o.calls != nil {
		*o.calls = append(*o.calls, "settlement")
	}
	if o.stampNow {
		o.settlement.ObservedAt = time.Now().UTC()
	}
	return o.settlement, o.err
}
func (o fixtureRetirementObserver) ObserveGuardedIncusTeardown(_ context.Context, _ SlotReuseIdentity) (SlotReuseTeardown, error) {
	if o.calls != nil {
		*o.calls = append(*o.calls, "teardown")
	}
	if o.stampNow {
		o.teardown.ObservedAt = time.Now().UTC()
	}
	return o.teardown, o.err
}
func (o fixtureRetirementObserver) ObserveGuardedIncusFence(_ context.Context, _ SlotReuseIdentity, _ int64) (SlotReuseFence, error) {
	if o.calls != nil {
		*o.calls = append(*o.calls, "fence")
	}
	if o.stampNow {
		o.fence.ObservedAt = time.Now().UTC()
	}
	return o.fence, o.err
}

func completeFixtureObserver() fixtureRetirementObserver {
	return fixtureRetirementObserver{
		stampNow:   true,
		settlement: SlotReuseSettlement{JobTerminal: true, PostJobFinished: true, AssignmentClosed: true, StartRetryClosed: true, OneJobEphemeral: false},
		teardown:   SlotReuseTeardown{InstanceAbsent: true, StorageReleased: true, ProcessesSettled: true},
		fence:      SlotReuseFence{WriterFenced: true, Epoch: 9999},
	}
}

// The observer supplies only fact flags and observation times: the attestation
// stamps the source class, request key, identity digest, runner-class scope and
// ledger epoch itself, in the fixed settlement/teardown/fence order.
func TestAttestGuardedIncusRetirementStampsObserverFacts(t *testing.T) {
	ctx := context.Background()
	f := retirementFixture(t)
	if _, err := f.store.RequestRetirement(ctx, f.request); err != nil {
		t.Fatal(err)
	}
	calls := []string{}
	observer := completeFixtureObserver()
	observer.calls = &calls
	evidence, err := f.store.AttestGuardedIncusRetirement(ctx, f.request, GuardedIncusRetirementScope{OneJobEphemeral: true}, observer)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls, []string{"settlement", "teardown", "fence"}) {
		t.Fatalf("observer called out of order: %v", calls)
	}
	digest := slotReuseIdentityDigest(evidence.Identity)
	for _, group := range []struct {
		source     SlotReuseSourceClass
		requestKey string
		digest     string
	}{
		{evidence.Settlement.Source, evidence.Settlement.RequestKey, evidence.Settlement.IdentityDigest},
		{evidence.Teardown.Source, evidence.Teardown.RequestKey, evidence.Teardown.IdentityDigest},
		{evidence.Fence.Source, evidence.Fence.RequestKey, evidence.Fence.IdentityDigest},
	} {
		if group.source != SlotReuseSourceGuardedIncus || group.requestKey != f.request.Key || group.digest != digest {
			t.Fatalf("fact group not stamped to the original identity: %+v", group)
		}
	}
	// The observer's runner-class flag and epoch are never trusted: the scope
	// declaration and the ledger epoch are stamped over them.
	if !evidence.Settlement.OneJobEphemeral || evidence.Fence.Epoch != evidence.Identity.Epoch || evidence.Fence.Epoch == 9999 {
		t.Fatalf("observer overrode scope or epoch: %+v %+v", evidence.Settlement, evidence.Fence)
	}
	if v := ClassifySlotReuse(f.request, evidence, f.store.now().UTC()); v.Status != SlotReuseCandidateComplete {
		t.Fatalf("complete observer evidence must classify complete: %+v", v)
	}
	// Classification is never permission: the guarded transaction still refuses
	// to commit against this unreconciled, unmarked store.
	before := sqliteSnapshot(t, f.store)
	if _, err := f.store.ReleaseRetiredSlot(ctx, f.request, evidence); err == nil {
		t.Fatal("complete classification committed without the ledger preconditions")
	}
	after := sqliteSnapshot(t, f.store)
	if !reflect.DeepEqual(before.Allocated, after.Allocated) || !reflect.DeepEqual(before.Reservations, after.Reservations) {
		t.Fatal("refused release moved accounting")
	}
	if _, err := f.store.LookupRelease(ctx, f.request.Key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("refused release wrote a tombstone")
	}
}

// Observer failures and missing observation times abort attestation; the hold
// never degrades into a guessed fact.
func TestAttestGuardedIncusRetirementObserverFailuresHold(t *testing.T) {
	ctx := context.Background()
	f := retirementFixture(t)
	if _, err := f.store.RequestRetirement(ctx, f.request); err != nil {
		t.Fatal(err)
	}
	now := f.store.now().UTC()
	failing := completeFixtureObserver()
	failing.err = errors.New("fixture observation unavailable")
	if _, err := f.store.AttestGuardedIncusRetirement(ctx, f.request, GuardedIncusRetirementScope{OneJobEphemeral: true}, failing); err == nil {
		t.Fatal("observer failure attested")
	}
	untimed := completeFixtureObserver()
	untimed.stampNow = false
	untimed.settlement.ObservedAt, untimed.fence.ObservedAt = now, now
	untimed.teardown.ObservedAt = time.Time{}
	if _, err := f.store.AttestGuardedIncusRetirement(ctx, f.request, GuardedIncusRetirementScope{OneJobEphemeral: true}, untimed); !errors.Is(err, ErrSlotReuseEvidence) {
		t.Fatalf("zero observation time attested: %v", err)
	}
	if _, err := f.store.LookupRelease(ctx, f.request.Key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("failed attestation wrote a tombstone")
	}
}
