//go:build linux

package admission

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestDetachedScopeGroupsPreserveSharedHostAndOtherLimits(t *testing.T) {
	original := []ServerGroup{
		{ID: "outer", Hosts: []string{"shared"}, Pools: []string{"original", "sibling"}, Repositories: []string{}},
		{ID: "sub", ParentID: "outer", Hosts: []string{"shared"}, Pools: []string{"original"}, Repositories: []string{}},
		{ID: "other", Hosts: []string{"shared", "another"}, Pools: []string{}, Repositories: []string{"remaining"}},
	}
	change := ActiveScopeDetachment{Host: "shared", GroupID: "outer", RepositoryID: "retiring", PoolID: "original"}
	got, err := detachedScopeGroups(original, change, false, true)
	if err != nil || len(got) != 2 || !reflect.DeepEqual(got[1], original[2]) ||
		!reflect.DeepEqual(got[0].Hosts, []string{"shared"}) || !reflect.DeepEqual(got[0].Pools, []string{"sibling"}) {
		t.Fatalf("shared route or sibling budget changed: %+v, %v", got, err)
	}
	if _, err := detachedScopeGroups(original, change, true, true); !errors.Is(err, ErrActiveScopeBlocked) {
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
