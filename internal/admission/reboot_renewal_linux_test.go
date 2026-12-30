package admission

import (
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
)

func rebootFixtureBoots(births []Tier1BirthScope) map[string]string {
	boots := map[string]string{}
	for i, b := range births {
		boots[b.Scope.PoolID] = fmt.Sprintf("%08x-2222-4222-8222-222222222222", i+1)
	}
	return boots
}

func rebootFixtureHistory(t *testing.T, writer *SQLiteStore, act Tier1ActivationRecord, receipt DormantBirthGroupReceipt) (RebootInput, int64, int64) {
	t.Helper()
	ctx := t.Context()
	draft, err := writer.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	draft.Groups[0].Limit = act.Spec.BirthScopes[0].Resources
	env := Tier1WriterEnvelope{
		OperationID: fleetHash("administrative edit"), Generation: 1,
		Role: Tier1RoleOperator, CallerFingerprint: act.Spec.OperatorClientLeaf,
	}
	seq, replay, err := writer.ReplaceActiveBrokerPolicy(ctx, env, draft)
	if err != nil || replay {
		t.Fatalf("administrative edit replay=%t err=%v", replay, err)
	}
	// Reproduce two host edits and two reviewed pool enables, while
	// retaining a work-free ledger and the original paired activation.
	fence, err := writer.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	inv := GuardedDirInventory{StockSource: receipt.StockSource, StockObservedAt: time.Now().UTC(), Stock: []GuardedDirInventoryStock{}}
	for _, b := range act.Spec.BirthScopes {
		inv.Hosts = append(inv.Hosts, GuardedDirInventoryHost{
			Host: b.Scope.Host, HostIdentitySHA256: b.Scope.HostIdentitySHA256, BootID: b.BootID,
			ObservedAt: time.Now().UTC(), Generations: []dirinventory.Generation{},
		})
	}
	if err := writer.CompleteGuardedDirInventory(ctx, fence, inv); err != nil {
		t.Fatal(err)
	}
	last := seq
	for _, birth := range act.Spec.BirthScopes {
		scope := birth.Scope
		op := env
		op.OperationID = fleetHash("enable host/" + scope.Host)
		change := PolicyChange{
			Action: "host_mode", Mode: "enabled", Reason: "fixture host",
			Target: scope.Host, Revision: PolicyRevision(sqliteSnapshot(t, writer).Config),
		}
		if _, _, err := writer.MutateActiveHost(ctx, op, change); err != nil {
			t.Fatal(err)
		}
		fleet, err := writer.ReadFleetScopes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(fleet.Scopes, func(r FleetScopeRow) bool { return r.PoolID == scope.PoolID })
		if i < 0 {
			t.Fatal("missing prospective pool")
		}
		op.OperationID = fleetHash("enable pool/" + scope.PoolID)
		last, _, err = writer.EnableCommissionedPool(ctx, op, FleetScopeChange{
			Host: scope.Host, GroupID: scope.GroupID, RepositoryID: scope.RepositoryID, PoolID: scope.PoolID,
			Revision: fleet.Revision, Review: fleet.Scopes[i].Review, Reason: "fixture pool", MaxRunners: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	in := RebootInput{
		Boots: rebootFixtureBoots(act.Spec.BirthScopes), Original: receipt,
		Drafts: map[string]BrokerPolicy{env.OperationID: draft},
	}
	return in, seq, last
}

func rebootFixtureEvidence(p DIRRenewalPlan, barrier RebootChallenge) *RebootEvidence {
	x := &RebootEvidence{
		Barrier: barrier, History: p.Reboot.History, Hosts: map[string]RebootHostEvidence{},
		EmptyHistory: map[string]string{}, RoleReadback: map[string]string{},
	}
	for _, k := range []string{"stock", "queues", "originals", "dispatches", "grants", "storage", "retirements", "writers", "registrations", "intake"} {
		x.EmptyHistory[k] = fleetHash(barrier.Challenge + "empty/" + k)
	}
	for _, pin := range p.Pins {
		x.RoleReadback[pin.Role] = fleetHash(barrier.Challenge + "installed/" + pin.Role)
	}
	for _, b := range p.Original.Spec.BirthScopes {
		key := b.Scope.PoolID
		seal, readback := p.hostProof(key)
		x.Hosts[key] = RebootHostEvidence{
			Previous: b.BootID, Current: p.Reboot.Boots[key], Seal: seal, Readback: readback,
			Custody: fleetHash(barrier.Challenge + "custody/" + key), Handoff: fleetHash(barrier.Challenge + "handoff/" + key),
		}
	}
	return x
}

func TestRebootRenewalPreflight(t *testing.T) {
	ctx := t.Context()
	writer, act, path, identity, receipt := dormantBirthWriter(t, nil)
	defer writer.Close()
	in, seq, last := rebootFixtureHistory(t, writer, act, receipt)
	first, err := writer.RebootPreflight(ctx, in)
	if err != nil || first.Route != "rebooted_administrative_pair" || len(first.Refusals) != 0 ||
		first.Review.AuditCounts["original_profile"] != 1 || len(first.Review.Operations) != 5 || first.Review.Operations[4].Sequence != last ||
		first.Review.Operations[0].Sequence != seq || first.Review.Operations[0].Class != "replace_broker_policy" {
		t.Fatalf("intact pair refused %v %v", first.Refusals, err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenActiveTier1UnactivatedSQLite(ctx, path, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reject := func(bad RebootInput, reason string) {
		t.Helper()
		got, err := reopened.RebootPreflight(ctx, bad)
		if err != nil || got.Route != "hold" || !slices.Contains(got.Refusals, reason) {
			t.Fatalf("expected %s, got %v %v", reason, got.Refusals, err)
		}
	}
	bad := in
	bad.Drafts = nil
	reject(bad, "unproved_operation")
	bad = in
	bad.Original.StockSource = fleetHash("another source")
	reject(bad, "unknown_or_workload_audit")
	bad = in
	bad.Boots = maps.Clone(in.Boots)
	a, b := act.Spec.BirthScopes[0], act.Spec.BirthScopes[1]
	for _, stale := range []string{a.BootID, b.BootID, in.Boots[b.Scope.PoolID]} {
		bad.Boots[a.Scope.PoolID] = stale
		reject(bad, "distinct_changed_boot_required")
	}
	again, err := reopened.RebootPreflight(ctx, in)
	if err != nil || fleetHash(first) != fleetHash(again) {
		t.Fatalf("preflight changed on restart %v", err)
	}
	status, err := reopened.InspectActiveTier1Status(ctx)
	if err != nil || status.AuditSequence != last {
		t.Fatalf("preflight advanced the ledger %v", err)
	}
	env := Tier1WriterEnvelope{OperationID: fleetHash("extra profile"), Generation: 1, Role: Tier1RoleOperator, CallerFingerprint: act.Spec.OperatorClientLeaf}
	if _, _, err := reopened.MutateActiveSizeProfile(ctx, env, ActiveSizeProfileChange{
		Action: "upsert", Name: "extra", CPUMillis: 1000, RAMMiB: 1024, DiskMiB: 1024,
	}); err != nil {
		t.Fatal(err)
	}
	reject(in, "profile_history")
}

func TestRebootRenewalWitness(t *testing.T) {
	// Exercise the receipt checks separately from platform signature and
	// installed inventory verification. No authority or service is enabled.
	writer, act, _, _, _ := dormantBirthWriter(t, nil)
	defer writer.Close()
	p := DIRRenewalPlan{
		Original: act, LastAudit: act.RecordSequence, NextGeneration: 2,
		InstallationSHA: fleetHash("installation"),
		Reboot:          &RebootReview{Epoch: 2, History: fleetHash("history"), Boots: rebootFixtureBoots(act.Spec.BirthScopes)},
	}
	roles := renewalRoles(&act.Spec)
	for _, name := range slices.Sorted(maps.Keys(roles)) {
		leaf := roles[name]
		prev := fleetHash("previous/" + name)
		if leaf != nil {
			prev = *leaf
		}
		p.Pins = append(p.Pins, RenewalPin{
			Role: name, Previous: prev, Installed: fleetHash("new/" + name),
			PreviousCA: fleetHash("old CA/" + name), InstalledCA: fleetHash("new CA/" + name),
		})
	}
	var err error
	p.Next, err = p.successor()
	if err != nil {
		t.Fatal(err)
	}
	id := act.Spec.BirthScopes[0].Scope.PoolID
	boot := p.Reboot.Boots[id]
	p.Reboot.Boots[id] = act.Spec.BirthScopes[1].BootID
	if _, err := p.successor(); err == nil {
		t.Fatal("other host's previous boot accepted")
	}
	p.Reboot.Boots[id] = boot
	at := time.Now().UTC().Truncate(time.Second)
	stage := rebootStage{Plan: p, At: at.Add(-time.Second), Permit: DIRRenewalWitness{
		Plan: p.Digest(), Fence: fleetHash("fence"), Installed: p.InstallationSHA, Queue: fleetHash("old queue"),
	}}
	fresh := func() DIRRenewalWitness {
		barrier := RebootChallenge{Plan: p.Digest(), Epoch: 3, Head: p.LastAudit + 2, Began: at, Challenge: fleetHash("challenge")}
		x := rebootFixtureEvidence(p, barrier)
		w := stage.Permit
		w.Post, w.Queue, w.Observed = x, fleetHash("fresh queue"), at.Unix()+1
		return w
	}
	if w := fresh(); !w.validHistory(p) || !stage.accepts(w) {
		t.Fatal("distinct paired evidence refused")
	}
	for name, change := range map[string]func(*DIRRenewalWitness){
		"old epoch":      func(w *DIRRenewalWitness) { w.Post.Barrier.Epoch-- },
		"head moved":     func(w *DIRRenewalWitness) { w.Post.Barrier.Head++ },
		"too early":      func(w *DIRRenewalWitness) { w.Observed-- },
		"stale":          func(w *DIRRenewalWitness) { w.Observed += 31 },
		"history":        func(w *DIRRenewalWitness) { w.Post.History = fleetHash("stale history") },
		"missing host":   func(w *DIRRenewalWitness) { delete(w.Post.Hosts, id) },
		"missing role":   func(w *DIRRenewalWitness) { delete(w.Post.RoleReadback, "writer") },
		"missing grants": func(w *DIRRenewalWitness) { delete(w.Post.EmptyHistory, "grants") },
		"prior queue":    func(w *DIRRenewalWitness) { w.Queue = stage.Permit.Queue },
		"stale receipt":  func(w *DIRRenewalWitness) { w.Post.EmptyHistory["queues"] = stage.Permit.Queue },
		"reused receipt": func(w *DIRRenewalWitness) { w.Post.RoleReadback["writer"] = w.Post.EmptyHistory["writers"] },
		"challenge":      func(w *DIRRenewalWitness) { w.Post.EmptyHistory["stock"] = w.Post.Barrier.Challenge },
		"wrong fence":    func(w *DIRRenewalWitness) { w.Fence = fleetHash("unrelated") },
		"wrong boot": func(w *DIRRenewalWitness) {
			h := w.Post.Hosts[id]
			h.Current = h.Previous
			w.Post.Hosts[id] = h
		},
	} {
		w := fresh()
		change(&w)
		if w.validHistory(p) && stage.accepts(w) {
			t.Fatalf("accepted %s", name)
		}
	}
}

func TestRebootRenewalIntake(t *testing.T) {
	ctx := t.Context()
	store := sqliteFixtureStore(t, fixture(time.Now()), true)
	before := sqliteSnapshot(t, store)
	if !before.Ready {
		t.Fatal("fixture needs a complete inventory")
	}
	interrupted := errors.New("interrupted before commit")
	err := store.transaction(ctx, func(tx *sql.Tx) error {
		if err := stopRebootIntake(tx); err != nil {
			return err
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) || !sqliteSnapshot(t, store).Ready {
		t.Fatalf("partial reboot transaction escaped rollback %v", err)
	}
	if err := store.transaction(ctx, stopRebootIntake); err != nil {
		t.Fatal(err)
	}
	after := sqliteSnapshot(t, store)
	if after.Ready || len(after.Config.Hosts) != len(before.Config.Hosts) {
		t.Fatal("reboot left intake ready or lost hosts")
	}
	for id, h := range after.Config.Hosts {
		old := before.Config.Hosts[id]
		if h.Healthy || h.Mode != "disabled" || h.Budget != old.Budget || !h.ObservedAt.Equal(old.ObservedAt) {
			t.Fatal("reboot refreshed evidence, changed capacity or left placement enabled")
		}
	}
}
