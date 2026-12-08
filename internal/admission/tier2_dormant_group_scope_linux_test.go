//go:build linux

package admission

import (
	"errors"
	"testing"
	"time"
)

func TestTier2DormantGroupScopedOriginalAndUnambiguousHistoricalReceipt(t *testing.T) {
	ctx := t.Context()
	s, in, connection := tier2MembershipFixture(t)
	l := in.Link
	f := Tier2DormantGroupScope{Actor: l.Actor, HostID: l.Enrollment.HostID, ConnectionID: l.Enrollment.ConnectionID, GroupID: l.GroupID,
		RegistrationID: l.Stock.RegistrationID, StageID: l.Stock.StageID, RepositoryID: l.Stock.RepositoryID, PoolID: l.Stock.PoolID,
		ProviderName: l.Stock.ProviderName, ForgeEndpoint: l.Stock.ForgeEndpoint, ExpectedEndpoint: connection.Endpoint, ExpectedProject: in.ExpectedProject}
	if _, found, err := s.ResolveTier2DormantGroupOriginal(ctx, f); err != nil || found {
		t.Fatal(found, err)
	}
	prior, err := s.CommitTier2DormantPoolLink(ctx, in.Link, time.Now(), LookupTier2LinkEnrollment)
	if err != nil {
		t.Fatal(err)
	}
	if got, found, err := s.ResolveTier2DormantGroupOriginal(ctx, f); err != nil || !found || got != prior {
		t.Fatal(found, err)
	}
	if _, found, err := s.ResolveTier2DormantGroupHistory(ctx, f); err != nil || found {
		t.Fatal(found, err)
	}
	a, err := s.StageTier2DormantGroupMembership(ctx, in, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got, found, err := s.ResolveTier2DormantGroupHistory(ctx, f); err != nil || !found || got != a {
		t.Fatal(found, err)
	}
	for _, mutate := range []func(*Tier2DormantGroupScope){
		func(v *Tier2DormantGroupScope) { v.Actor = "wrong actor" },
		func(v *Tier2DormantGroupScope) { v.HostID = "wrong-host" },
		func(v *Tier2DormantGroupScope) { v.ConnectionID = "wrong-connection" },
		func(v *Tier2DormantGroupScope) { v.ExpectedEndpoint = "https://192.0.2.10:8443" },
		func(v *Tier2DormantGroupScope) { v.ExpectedProject = "wrong-project" },
		func(v *Tier2DormantGroupScope) { v.ProviderName = "wrong-provider" },
		func(v *Tier2DormantGroupScope) { v.ForgeEndpoint = "wrong-forge" },
		func(v *Tier2DormantGroupScope) { v.StageID = v.GroupID },
	} {
		changed := f
		mutate(&changed)
		if _, found, err := s.ResolveTier2DormantGroupHistory(ctx, changed); found || !errors.Is(err, ErrTier2LinkConflict) {
			t.Fatalf("foreign scope accepted: %+v %v %v", changed, found, err)
		}
	}
	policy, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	policy.Groups[0].Name = "Next revision"
	if err = s.ReplaceBrokerPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	in.ExpectedGroupRevision++
	b, err := s.StageTier2DormantGroupMembership(ctx, in, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.TransitionConnection(ctx, connection.ID, connection.Revision, "revoked", ""); err != nil {
		t.Fatal(err)
	}
	if got, found, err := s.ResolveTier2DormantGroupOriginal(ctx, f); err != nil || !found || got != prior {
		t.Fatal(found, err)
	}
	if _, found, err := s.ResolveTier2DormantGroupHistory(ctx, f); found || !errors.Is(err, ErrTier2LinkConflict) {
		t.Fatal(found, err)
	}
	if got, found, err := s.LookupTier2DormantGroupMembership(ctx, in); err != nil || !found || got != b {
		t.Fatal(found, err)
	}
}
