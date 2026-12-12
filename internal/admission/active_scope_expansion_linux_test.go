//go:build linux

package admission

import (
	"database/sql"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

func TestDetachedScopeGroupsPreserveSharedHostAndOtherLimits(t *testing.T) {
	original := []ServerGroup{
		{ID: "outer", Hosts: []string{"shared"}, Pools: []string{"original", "sibling"}, Repositories: []string{}},
		{ID: "sub", ParentID: "outer", Hosts: []string{"shared"}, Pools: []string{"original"}, Repositories: []string{}},
		{ID: "other", Hosts: []string{"shared", "another"}, Pools: []string{}, Repositories: []string{"remaining"}},
	}
	change := ActiveScopeDetachment{Host: "shared", GroupID: "outer", RepositoryID: "retiring", PoolID: "original"}
	spec := Tier1ActivationSpec{Scopes: []Tier1ScopePin{{Host: "shared", GroupID: "outer", PoolID: "sibling"}}}
	got, err := detachedScopeGroups(original, change, spec, false, true)
	if err != nil || len(got) != 2 || !reflect.DeepEqual(got[1], original[2]) ||
		!reflect.DeepEqual(got[0].Hosts, []string{"shared"}) || !reflect.DeepEqual(got[0].Pools, []string{"sibling"}) {
		t.Fatalf("shared route or sibling budget changed: %+v, %v", got, err)
	}
	if _, err := detachedScopeGroups(original, change, spec, true, true); !errors.Is(err, ErrActiveScopeBlocked) {
		t.Fatalf("last server removed from nonempty group: %v", err)
	}
}

func TestActiveScopeDigestBindsHostPolicyWithoutInvalidatingHealthRefresh(t *testing.T) {
	c := Config{Hosts: map[string]Host{"shared": {Mode: "disabled"}}}
	review := func() string {
		return activeScopeDigest(1, "activation", c, 9, "detach", ActiveScopeDetachment{Host: "shared"})
	}
	initial := review()
	h := c.Hosts["shared"]
	h.ObservedAt = time.Now().UTC()
	h.Healthy = true
	c.Hosts["shared"] = h
	if initial != review() {
		t.Fatal("fresh inventory alone invalidated an unchanged host policy")
	}
	h.Mode = "enabled"
	c.Hosts["shared"] = h
	if initial == review() {
		t.Fatal("host reactivation did not invalidate detachment review")
	}
}

func TestConcurrentFleetRequiresIndependentBirthOnReviewAndCommit(t *testing.T) {
	budget := Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
	in := ActiveScopeEnrollment{
		Host: "shared", GroupID: "88888888-8888-4888-8888-888888888888",
		RepositoryID: "22222222-2222-4222-8222-222222222222", PoolID: "11111111-1111-4111-8111-111111111111",
		HostBudget: budget, PoolBudget: budget, Fixed: &ActiveFixedScope{},
	}
	if !validActiveScopeEnrollment(in) {
		t.Fatal("expected structurally valid fixed enrollment")
	}
	act := Tier1ActivationRecord{Spec: Tier1ActivationSpec{ConcurrentDirPools: true}}
	if _, err := evaluateActiveScopeEnrollmentTx(nil, act, Tier1WriterAuthorityState{}, in); !errors.Is(err, ErrDenied) {
		t.Fatalf("fixed enrollment admitted to concurrent scope: %v", err)
	}
}

func TestDetachLastRouteInOneOfTwoSharedGroups(t *testing.T) {
	const (
		groupA = "11111111-1111-4111-8111-111111111111"
		groupB = "22222222-2222-4222-8222-222222222222"
		child  = "33333333-3333-4333-8333-333333333333"
		remove = "44444444-4444-4444-8444-444444444444"
		remain = "55555555-5555-4555-8555-555555555555"
		other  = "66666666-6666-4666-8666-666666666666"
		repo   = "77777777-7777-4777-8777-777777777777"
	)
	ctx := t.Context()
	size := Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
	h := Host{Budget: size, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}
	store := sqliteFixtureStore(t, Config{Global: size, MaxObservationAge: time.Minute, Hosts: map[string]Host{"shared": h, "second": h}, Pools: map[string]Pool{
		remove: {Budget: size, Hosts: []string{"shared"}}, remain: {Budget: size, Hosts: []string{"second"}}, other: {Budget: size, Hosts: []string{"shared"}},
	}}, true)
	policy := BrokerPolicy{Repositories: []BrokerRepositoryPolicy{{ID: repo, Weight: 1, Pools: []BrokerPoolPolicy{{ID: remove}, {ID: remain}, {ID: other}}}}, Groups: []ServerGroup{
		{ID: groupA, Name: "first", Hosts: []string{"shared", "second"}, Repositories: []string{}, Pools: []string{remove, remain}, Limit: size},
		{ID: child, ParentID: groupA, Name: "small", Hosts: []string{"shared", "second"}, Repositories: []string{}, Pools: []string{remove, remain}, Limit: size},
		{ID: groupB, Name: "other", Hosts: []string{"shared"}, Repositories: []string{}, Pools: []string{other}, Limit: size},
	}}
	if err := store.ReplaceBrokerPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	act := Tier1ActivationRecord{Spec: Tier1ActivationSpec{BirthScopes: []Tier1BirthScope{
		{Scope: dircommission.Scope{Host: "shared", PoolID: remove, GroupID: groupA, RepositoryID: repo}},
		{Scope: dircommission.Scope{Host: "second", PoolID: remain, GroupID: groupA, RepositoryID: repo}},
		{Scope: dircommission.Scope{Host: "shared", PoolID: other, GroupID: groupB, RepositoryID: repo}},
	}}}
	// Historical siblings cannot keep an active group membership.
	act.Spec.Scopes = []Tier1ScopePin{{Host: "shared", GroupID: groupA, PoolID: "historical"}}
	act.Spec.detachedPools = map[string]bool{"historical": true}
	change := ActiveScopeDetachment{Host: "shared", PoolID: remove, GroupID: groupA, RepositoryID: repo, Revision: 1}
	review := func() ActiveScopeReview {
		t.Helper()
		var out ActiveScopeReview
		if err := store.readTransaction(ctx, func(tx *sql.Tx) error {
			var err error
			out, _, _, err = checkActiveScopeDetachmentTx(tx, act, Tier1WriterAuthorityState{Generation: 1}, change, time.Now())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if r := review(); len(r.Blockers) != 0 || r.Impact.HostRemoved || r.Impact.RepositoryGone {
		t.Fatalf("wrong preview %+v", r)
	}
	next := policy
	next.Repositories = slices.Clone(policy.Repositories)
	next.Repositories[0].Pools = next.Repositories[0].Pools[1:]
	var err error
	next.Groups, err = detachedScopeGroups(policy.Groups, change, act.Spec, false, false)
	if err != nil || len(next.Groups) != 3 || !slices.Equal(next.Groups[0].Hosts, []string{"second"}) || !slices.Equal(next.Groups[1].Hosts, []string{"second"}) || !reflect.DeepEqual(next.Groups[2], policy.Groups[2]) {
		t.Fatalf("unexpected group memberships %+v %v", next.Groups, err)
	}
	after := act.Spec
	after.detachedPools = map[string]bool{remove: true, "historical": true}
	if err := store.readTransaction(ctx, func(tx *sql.Tx) error {
		if err := checkGroupEdit(tx, policy, next, time.Now()); err != nil {
			return err
		}
		return checkActivatedPolicy(tx, next, after)
	}); err != nil {
		t.Fatal("subsequent policy edits blocked", err)
	}
	if err := store.transaction(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO reservations(request_key,pool,host,cpu,ram,disk,runners,state,created_at,accounting_version) VALUES('held',?,'shared',1000,1024,4096,1,'unknown',?,27)`, other, time.Now().UTC().Format(time.RFC3339Nano))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if r := review(); len(r.Blockers) != 1 || !strings.Contains(r.Blockers[0], "retained charges") {
		t.Fatalf("review missed shared-host charge %+v", r)
	}
}

func TestActiveScopeEnrollmentChecksInheritedGroups(t *testing.T) {
	ctx := t.Context()
	s, env := openDirLaneReservationStore(t)
	act, _, err := s.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sc := act.Spec.Scopes[0]
	env.Role, env.CallerFingerprint = Tier1RoleOperator, act.Spec.OperatorClientLeaf
	readPolicy := func() BrokerPolicy {
		t.Helper()
		p, err := s.BrokerPolicy(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := readPolicy()
	p.Groups = append(p.Groups, ServerGroup{ID: "99999999-9999-4999-8999-999999999999", Name: "subset", ParentID: sc.GroupID, Hosts: []string{sc.Host}, Repositories: []string{sc.RepositoryID}, Pools: []string{}, Limit: p.Groups[0].Limit})
	if _, _, err := s.ReplaceActiveBrokerPolicy(ctx, env, p); err != nil {
		t.Fatal(err)
	}
	before := readPolicy()
	const pool = "33333333-3333-4333-8333-333333333333"
	budget := Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
	in := ActiveScopeEnrollment{Host: "b", GroupID: sc.GroupID, RepositoryID: sc.RepositoryID, PoolID: pool, HostBudget: budget, PoolBudget: budget, Reason: "add second pool",
		Fixed: &ActiveFixedScope{Owner: Tier1OwnerIdentityPin{Host: "b"}, Authority: StockProviderAuthority{Controller: act.Spec.ControllerID, PoolID: pool, ClientFingerprint: strings.Repeat("a", 64)}}}
	review := func(in ActiveScopeEnrollment) ActiveScopeReview {
		t.Helper()
		r, err := s.ReviewActiveScopeEnrollment(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := review(in)
	if len(r.Blockers) != 1 || !strings.Contains(r.Blockers[0], "subset") || !strings.Contains(r.Blockers[0], "individually") {
		t.Fatalf("missing guidance %+v", r)
	}
	in.Review = r.Review
	env.OperationID = strings.Repeat("d", 64)
	if _, _, _, err := s.EnrollActiveScope(ctx, env, in, dircommission.Observation{}, stockidentity.Observation{}, nativeapi.Policy{}); !errors.Is(err, ErrActiveScopeBlocked) {
		t.Fatalf("commit returned %v", err)
	}
	if !reflect.DeepEqual(readPolicy(), before) {
		t.Fatal("blocked enrollment changed policy")
	}
	other := in
	other.GroupID = "77777777-7777-4777-8777-777777777777"
	other.NewGroup = &ServerGroup{ID: other.GroupID, Name: "other"}
	if r := review(other); !slices.ContainsFunc(r.Blockers, func(b string) bool { return strings.Contains(b, "Commissioned group") }) {
		t.Fatalf("missed conflicting outer group %+v", r)
	}
	in.Host, in.Fixed.Owner.Host = sc.Host, sc.Host
	if r := review(in); len(r.Blockers) != 0 {
		t.Fatalf("compatible server blocked %+v", r)
	}
	in.Host, in.Fixed.Owner.Host = "b", "b"
	p = readPolicy()
	for i, g := range p.Groups {
		if g.ParentID != "" {
			p.Groups[i].Repositories = []string{}
			p.Groups[i].Pools = []string{sc.PoolID}
		}
	}
	env.OperationID = strings.Repeat("e", 64)
	if _, _, err := s.ReplaceActiveBrokerPolicy(ctx, env, p); err != nil {
		t.Fatal(err)
	}
	if after := review(in); len(after.Blockers) != 0 || after.Review == r.Review {
		t.Fatalf("new placement review %+v", after)
	}
	other.Host, other.Fixed.Owner.Host = sc.Host, sc.Host
	if err := s.transaction(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO reservations(request_key,pool,host,cpu,ram,disk,runners,state,created_at,accounting_version) VALUES('held',?,?,1000,1024,4096,1,'unknown',?,27)`, sc.PoolID, sc.Host, time.Now().UTC().Format(time.RFC3339Nano))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if r := review(other); !slices.ContainsFunc(r.Blockers, func(b string) bool { return strings.Contains(b, "retained charges") }) {
		t.Fatalf("review missed group change on charged host %+v", r)
	}
}
