package admission

import (
	"errors"
	"reflect"
	"testing"
)

func TestStockRepositoryDormantLinkRetainsExactDisabledAssignmentWithoutCapacity(t *testing.T) {
	ctx := t.Context()
	s, in, conn := tier2MembershipFixture(t)
	enrollment := in.Link.Enrollment
	pin := Tier2StockStageTargetPin{HostID: enrollment.HostID, CredentialRef: conn.CredentialRef, Endpoint: conn.Endpoint,
		Project: conn.Project, StoragePool: "runner-pool", DaemonSPKISHA256: conn.ServerKeySHA256}
	const repoID = "a9174c52-a3b0-47a2-a36b-cf842bbbd48a"
	const poolID = "220ab31c-bb0b-4bb1-a08b-37830c14f233"
	const provider = "stock-fixture"
	policy, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.StockRepositoryPolicyLinkReady(ctx, pin, repoID, poolID, provider) {
		t.Fatal("missing runtime mapping was eligible for capacity policy")
	}
	wrong := enrollment
	wrong.ConnectionRevision++
	if _, err := s.StageStockRepositoryLink(ctx, pin, wrong, repoID, poolID, provider, "verified stock stage", s.now()); !errors.Is(err, ErrDenied) {
		t.Fatalf("changed enrollment accepted: %v", err)
	}
	link, err := s.StageStockRepositoryLink(ctx, pin, enrollment, repoID, poolID, provider, "verified stock stage", s.now())
	if err != nil || link.State != "linked" || link.PoolID != poolID || link.HostID != pin.HostID || link.Revision <= 0 {
		t.Fatalf("exact staged link: %+v err=%v", link, err)
	}
	if retry, err := s.StageStockRepositoryLink(ctx, pin, enrollment, repoID, poolID, provider, "verified stock stage", s.now()); err != nil || retry != link {
		t.Fatalf("exact retry created different state: %+v err=%v", retry, err)
	}
	after, err := s.Snapshot(ctx)
	if err != nil || !reflect.DeepEqual(before.Config, after.Config) || before.Ready != after.Ready {
		t.Fatalf("inactive link changed admission topology: %v", err)
	}
	latest, err := s.BrokerPolicy(ctx)
	if err != nil || !reflect.DeepEqual(policy, latest) {
		t.Fatalf("inactive link changed admission policy: %v", err)
	}
	latest.Repositories = append(latest.Repositories, BrokerRepositoryPolicy{ID: repoID, Weight: 1, MaxRunners: 1, Pools: []BrokerPoolPolicy{{ID: poolID, MaxRunners: 1}}})
	if err := s.ReplaceBrokerPolicy(ctx, latest); !errors.Is(err, ErrDenied) {
		t.Fatalf("generic policy edit published a dormant link: %v", err)
	}
	if _, err := s.LinkStockRepositoryPolicy(ctx, pin, enrollment, policy.Revision, link.Revision, repoID, poolID, provider, "without runtime mapping", s.now()); !errors.Is(err, ErrDenied) {
		t.Fatalf("dedicated policy publication accepted missing mapping: %v", err)
	}
	if err := s.WithdrawStockRepositoryDormantLink(ctx, repoID, link.Revision+1, "stale review"); !errors.Is(err, ErrBrokerConflict) {
		t.Fatalf("different review withdrew the link: %v", err)
	}
	if err := s.WithdrawStockRepositoryDormantLink(ctx, repoID, link.Revision, "withdraw disabled link"); err != nil {
		t.Fatal(err)
	}
	if withdrawn, err := s.StockRepositoryDormantLink(ctx, repoID); err != nil || withdrawn.State != "withdrawn" || withdrawn.EnrollmentID != enrollment.ID {
		t.Fatalf("withdrawal lost the exact historic link: %+v err=%v", withdrawn, err)
	}
	if _, err := s.StageStockRepositoryLink(ctx, pin, enrollment, repoID, poolID, provider, "replayed stage", s.now()); !errors.Is(err, ErrBrokerConflict) {
		t.Fatalf("replayed stage revived withdrawn link: %v", err)
	}
}
