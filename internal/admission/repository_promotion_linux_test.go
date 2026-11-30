package admission

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type fixtureRepositoryFence struct{ h RepositoryPoolHandoff }

func (f fixtureRepositoryFence) WithQualifiedPool(_ context.Context, _ RepositoryPoolTarget, use func(RepositoryPoolHandoff) error) error {
	return use(f.h)
}
func TestRepositoryMembershipFreshFencePolicyAndProfile(t *testing.T) {
	f, r, o, policies := poolProfileFixture(t)
	s := f.store
	ctx := context.Background()
	cfg := sqliteSnapshot(t, s).Config
	cfg.Global.Disk = 65536
	h := cfg.Hosts["a"]
	h.Budget.Disk = 32768
	cfg.Hosts["a"] = h
	raw, _ := json.Marshal(cfg)
	if _, e := s.db.Exec("UPDATE metadata SET config=?", raw); e != nil {
		t.Fatal(e)
	}
	prof, e := s.RegisterBrokerPoolProfile(ctx, r, o, policies)
	if e != nil {
		t.Fatal(e)
	}
	const group = "33333333-3333-4333-8333-333333333333"
	gr := ServerGroup{ID: group, Name: "test", Hosts: []string{"a"}, Pools: []string{}, Repositories: []string{}, Limit: Resources{CPU: 4000, RAM: 8192, Runners: 2}}
	original := BrokerPolicy{Repositories: []BrokerRepositoryPolicy{}, Groups: []ServerGroup{gr}}
	if e = s.ReplaceBrokerPolicy(ctx, original); e != nil {
		t.Fatal(e)
	}
	tg := RepositoryPoolTarget{WorkflowLabelsDigest: strings.Repeat("9", 64), Repository: profileRepo, Pool: profilePool, Group: group, Stage: "44444444-4444-4444-8444-444444444444", Management: strings.Repeat("a", 64), Journal: strings.Repeat("b", 64), Recipe: strings.Repeat("c", 64), Provider: "capacity", GitHubID: 42, StagedRevision: 1, MaxRunners: 4}
	var lin string
	if e = s.db.QueryRow("SELECT lineage_id FROM ledger_lineage WHERE id=1").Scan(&lin); e != nil {
		t.Fatal(e)
	}
	ff := fixtureRepositoryFence{RepositoryPoolHandoff{Target: tg, Ledger: lin, Source: prof.SourceIdentity, Controller: prof.Authority.Controller, ProviderLeaf: prof.Authority.ClientFingerprint, RouteRevision: strings.Repeat("e", 64), ProfileSequence: prof.Sequence, Expires: s.now().Add(time.Minute)}}
	review := func() (RepositoryPoolPromotion, error) { return s.RepositoryMembership(ctx, tg, ff, "", false) }
	plan, e := review()
	if e != nil || plan.MaxRunners != 2 || plan.PolicyRevision != 1 {
		t.Fatal(plan, e)
	}
	for _, mutate := range []func(*RepositoryPoolHandoff){func(h *RepositoryPoolHandoff) { h.Ledger = strings.Repeat("7", 64) }, func(h *RepositoryPoolHandoff) { h.Expires = s.now() }, func(h *RepositoryPoolHandoff) { h.Target.GitHubID++ }, func(h *RepositoryPoolHandoff) { h.Target.ExistingPool = !h.Target.ExistingPool }, func(h *RepositoryPoolHandoff) { h.ProfileSequence++ }, func(h *RepositoryPoolHandoff) { h.RouteRevision = strings.Repeat("d", 64) }, func(h *RepositoryPoolHandoff) { h.ProviderLeaf = strings.Repeat("1", 64) }} {
		next := ff
		mutate(&next.h)
		if _, e = s.RepositoryMembership(ctx, tg, next, plan.Revision, true); e == nil {
			t.Fatal("stale or unqualified promotion accepted")
		}
	}
	original.Revision = 1
	if e = s.ReplaceBrokerPolicy(ctx, original); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RepositoryMembership(ctx, tg, ff, plan.Revision, true); !errors.Is(e, ErrBrokerConflict) {
		t.Fatal("same-document ABA", e)
	}
	fresh, e := review()
	if e != nil || fresh.Revision == plan.Revision {
		t.Fatal(e)
	}
	next, e := s.RepositoryMembership(ctx, tg, ff, fresh.Revision, true)
	if e != nil || next.PolicyRevision != 3 {
		t.Fatal(next, e)
	}
	if _, e = s.RepositoryMembership(ctx, tg, ff, fresh.Revision, true); e == nil {
		t.Fatal("duplicate confirmation")
	}
	// Simulate a lost response or interruption after the ledger commit and
	// before the separate journal insert. An exact current handoff recovers
	// the original receipt; it must not commit twice or claim activation.
	other, err := OpenSQLite(s.path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	wantResume := next
	wantResume.Recovered = true
	reopened, err := other.RepositoryMembership(ctx, tg, ff, "", false)
	if err != nil || reopened != wantResume {
		t.Fatal("could not rediscover exact committed receipt after restart", reopened, err)
	}
	for i := 0; i < 2; i++ {
		resumed, err := other.ConfirmRepositoryMembership(ctx, tg, ff, fresh.Revision)
		if err != nil || resumed != wantResume {
			t.Fatal("exact promotion retry failed", resumed, err)
		}
	}
	var receiptCount int
	if err := s.db.QueryRow("SELECT count(*) FROM audit WHERE kind='repository_pool_membership_promoted'").Scan(&receiptCount); err != nil || receiptCount != 1 {
		t.Fatal("recovery duplicated promotion receipt", receiptCount, err)
	}
	if _, err := s.ConfirmRepositoryMembership(ctx, tg, ff, strings.Repeat("1", 64)); !errors.Is(err, ErrBrokerConflict) {
		t.Fatal("wrong ticket recovered", err)
	}
	changed := ff
	changed.h.RouteRevision = strings.Repeat("2", 64)
	if _, err := s.ConfirmRepositoryMembership(ctx, tg, changed, fresh.Revision); !errors.Is(err, ErrBrokerConflict) {
		t.Fatal("superseded route recovered", err)
	}
	// A matching policy must never synthesize evidence if its receipt is missing.
	var originalKey string
	if e := s.db.QueryRow("SELECT request_key FROM audit WHERE kind='repository_pool_membership_promoted'").Scan(&originalKey); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE audit SET request_key='missing' WHERE kind='repository_pool_membership_promoted'"); e != nil {
		t.Fatal(e)
	}
	if _, e := other.RepositoryMembership(ctx, tg, ff, "", false); !errors.Is(e, ErrBrokerConflict) {
		t.Fatal("rediscovered unsupported membership", e)
	}
	if _, e := other.ConfirmRepositoryMembership(ctx, tg, ff, fresh.Revision); !errors.Is(e, ErrBrokerConflict) {
		t.Fatal("recovered without exact receipt", e)
	}
	if _, e := s.db.Exec("UPDATE audit SET request_key=? WHERE kind='repository_pool_membership_promoted'", originalKey); e != nil {
		t.Fatal(e)
	}
	out, e := s.BrokerPolicy(ctx)
	if e != nil || out.Revision != 3 || len(out.Repositories) != 1 || out.Repositories[0].Pools[0] != (BrokerPoolPolicy{ID: profilePool, MaxRunners: 2}) || out.Groups[0].Repositories[0] != profileRepo {
		t.Fatal(out, e)
	}
	// Exercise the real downstream grant + stock placement boundary. An
	// accepted placement is not a dispatched native runner or an executed job.
	state, e := s.ReadBrokerGrantState(ctx)
	if e != nil {
		t.Fatal(e)
	}
	now := s.now()
	spec := BrokerGrantSpec{Authority: prof.Authority, Host: "a", HostBindingSequence: state.HostBindings["a"].Sequence, Resources: prof.Resources, Execution: prof.Execution, ExpiresAt: now.Add(time.Minute)}
	batch := BrokerGrantBatch{ID: strings.Repeat("3", 64), ExpectedSequence: state.Sequence, PolicyRevision: state.Policy.Revision, EvidenceNotBefore: &now, Grants: []BrokerGrantSpec{spec, spec, spec}}
	if _, e = s.IssueBrokerGrants(ctx, batch); e == nil {
		t.Fatal("group/repository/pool ceiling bypass")
	}
	batch.Grants = batch.Grants[:1]
	if _, e = s.IssueBrokerGrants(ctx, batch); e != nil {
		t.Fatal("qualified grant", e)
	}
	req := placementRequest("enrolled-runner")
	req.Pool = profilePool
	req.Hosts = []string{"a"}
	req.Key = executionKey(req.Execution, profilePool)
	req.Resources = prof.Resources
	placed, e := s.AdmitStockProviderPlacement(ctx, req, prof.Authority, stockDigest())
	if e != nil || placed.Request.Host != "a" || placed.Request.Pool != profilePool {
		t.Fatal(placed, e)
	}
	state, e = s.ReadBrokerGrantState(ctx)
	if e != nil || len(state.Grants) != 1 || state.Allocated.Pools[profilePool] != prof.Resources {
		t.Fatal("one charge expected after grant redemption", state.Allocated, e)
	}
	if _, err := s.ConfirmRepositoryMembership(ctx, tg, ff, fresh.Revision); err == nil {
		t.Fatal("charged pool accepted for resumed activation")
	}

}

// matchingRepositoryFence binds the qualified handoff to the exact target it
// was invoked with, like a real adapter scoped to the reviewed stage.
type matchingRepositoryFence struct{ h RepositoryPoolHandoff }

func (f matchingRepositoryFence) WithQualifiedPool(_ context.Context, t RepositoryPoolTarget, use func(RepositoryPoolHandoff) error) error {
	h := f.h
	h.Target = t
	return use(h)
}

// The saved stage binds the reviewed workflow labels and the broker policy
// revision observed at attach time. A pinned pool that no longer resolves the
// reviewed labels (empty digest) or a staged revision ahead of the current
// policy fails closed before any membership is computed or committed.
func TestRepositoryMembershipRejectsUnresolvedLabelsAndStaleStagedRevision(t *testing.T) {
	f, r, o, policies := poolProfileFixture(t)
	s := f.store
	ctx := context.Background()
	cfg := sqliteSnapshot(t, s).Config
	cfg.Global.Disk = 65536
	h := cfg.Hosts["a"]
	h.Budget.Disk = 32768
	cfg.Hosts["a"] = h
	raw, _ := json.Marshal(cfg)
	if _, e := s.db.Exec("UPDATE metadata SET config=?", raw); e != nil {
		t.Fatal(e)
	}
	prof, e := s.RegisterBrokerPoolProfile(ctx, r, o, policies)
	if e != nil {
		t.Fatal(e)
	}
	const group = "33333333-3333-4333-8333-333333333333"
	original := BrokerPolicy{Repositories: []BrokerRepositoryPolicy{}, Groups: []ServerGroup{{ID: group, Name: "test", Hosts: []string{"a"}, Pools: []string{}, Repositories: []string{}, Limit: Resources{CPU: 4000, RAM: 8192, Runners: 2}}}}
	if e = s.ReplaceBrokerPolicy(ctx, original); e != nil {
		t.Fatal(e)
	}
	policy, e := s.BrokerPolicy(ctx)
	if e != nil || policy.Revision != 1 {
		t.Fatal(policy, e)
	}
	tg := RepositoryPoolTarget{WorkflowLabelsDigest: strings.Repeat("9", 64), Repository: profileRepo, Pool: profilePool, Group: group, Stage: "44444444-4444-4444-8444-444444444444", Management: strings.Repeat("a", 64), Journal: strings.Repeat("b", 64), Recipe: strings.Repeat("c", 64), Provider: "capacity", GitHubID: 42, StagedRevision: 1, MaxRunners: 4}
	var lin string
	if e = s.db.QueryRow("SELECT lineage_id FROM ledger_lineage WHERE id=1").Scan(&lin); e != nil {
		t.Fatal(e)
	}
	ff := matchingRepositoryFence{RepositoryPoolHandoff{Ledger: lin, Source: prof.SourceIdentity, Controller: prof.Authority.Controller, ProviderLeaf: prof.Authority.ClientFingerprint, RouteRevision: strings.Repeat("e", 64), ProfileSequence: prof.Sequence, Expires: s.now().Add(time.Minute)}}
	membership := func(target RepositoryPoolTarget) (RepositoryPoolPromotion, error) {
		return s.RepositoryMembership(ctx, target, ff, "", false)
	}
	unresolved := tg
	unresolved.WorkflowLabelsDigest = ""
	if _, e = membership(unresolved); !errors.Is(e, ErrRepositoryFence) {
		t.Fatal("unresolved workflow labels accepted", e)
	}
	stale := tg
	stale.StagedRevision = policy.Revision + 1
	if _, e = membership(stale); !errors.Is(e, ErrBrokerConflict) {
		t.Fatal("stale staged revision accepted", e)
	}
	negative := tg
	negative.StagedRevision = -1
	if _, e = membership(negative); !errors.Is(e, ErrRepositoryFence) {
		t.Fatal("negative staged revision accepted", e)
	}
	after, e := s.BrokerPolicy(ctx)
	if e != nil || after.Revision != 1 || len(after.Repositories) != 0 || len(after.Groups) != 1 || len(after.Groups[0].Repositories) != 0 {
		t.Fatal("failed-closed membership changed policy", after, e)
	}
	var promoted int
	if e = s.db.QueryRow("SELECT count(*) FROM audit WHERE kind='repository_pool_membership_promoted'").Scan(&promoted); e != nil || promoted != 0 {
		t.Fatal("failed-closed membership was audited as promoted", promoted, e)
	}
	// The unchanged stage still reviews cleanly against the same fence.
	plan, e := membership(tg)
	if e != nil || plan.MaxRunners != 2 || plan.PolicyRevision != 1 {
		t.Fatal("healthy stage no longer reviews", plan, e)
	}
}
