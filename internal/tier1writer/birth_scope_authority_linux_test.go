//go:build linux

package tier1writer

import (
	"errors"
	"reflect"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// This route is entirely unborn. The operator can publish a ceiling, but
// neither the enrollment receipt nor its dedicated birth certificate creates
// an ordinary native owner, profile, or grant.
func TestUnbornScopePolicyAndImmutableActivationReceipt(t *testing.T) {
	ctx := t.Context()
	x := NewBirthUnattendedFixture(t, func(controller, group, host string) string {
		return DeterministicOperationID("first-birth", controller+"/"+group+"/"+host)
	})
	s := x.Server.Store()
	activation, auth, err := s.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	receipts, err := s.PreparedDirBirthScopes(ctx)
	if err != nil || len(receipts) != 2 {
		t.Fatalf("original preparations %d: %v", len(receipts), err)
	}
	for _, receipt := range receipts {
		b, ok := activation.Spec.PendingBirthScope(receipt.Scope.PoolID)
		if !ok || !reflect.DeepEqual(receipt, b) {
			t.Fatal("original scope changed")
		}
	}
	original, err := admission.ActivateTier1ActiveLedger(ctx, x.f.dbPath, x.f.idPath, activation.Spec)
	if err != nil || original.PayloadHash != activation.PayloadHash || original.RecordSequence != activation.RecordSequence {
		t.Fatalf("activation replay %v", err)
	}
	tampered := activation.Spec
	tampered.BirthScopes = append([]admission.Tier1BirthScope(nil), tampered.BirthScopes...)
	tampered.BirthScopes[0].Scope.RequestKey = tampered.BirthScopes[1].Scope.RequestKey
	if _, err := admission.ActivateTier1ActiveLedger(ctx, x.f.dbPath, x.f.idPath, tampered); !errors.Is(err, admission.ErrTier1NotActivated) {
		t.Fatalf("rewritten first allocation accepted: %v", err)
	}
	role := func(id string) admission.Tier1WriterEnvelope {
		return admission.Tier1WriterEnvelope{Role: admission.Tier1RoleOperator, CallerFingerprint: activation.Spec.OperatorClientLeaf, Generation: auth.Generation, OperationID: DeterministicOperationID("scope-policy", id)}
	}
	p, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := range p.Repositories {
		p.Repositories[i].MaxRunners = 0
		for j := range p.Repositories[i].Pools {
			p.Repositories[i].Pools[j].MaxRunners = 0
			p.Repositories[i].Pools[j].WarmIdle = 0
		}
	}
	if _, _, err := s.ReplaceActiveBrokerPolicy(ctx, role("inactive"), p); err != nil {
		t.Fatal(err)
	}
	view, err := s.ReadFleetScopes(ctx)
	if err != nil || len(view.Scopes) != 2 {
		t.Fatalf("pending review %+v, %v", view, err)
	}
	row := view.Scopes[0]
	if row.Status != "ready_to_enable_first_birth" || row.BirthReceipt == "" || row.HostSequence != "" || row.OwnerSequence != "" || row.ProfileSequence != "" {
		t.Fatalf("incorrect pending review %+v", row)
	}
	change := admission.FleetScopeChange{Host: row.Host, GroupID: row.GroupID, RepositoryID: row.RepositoryID, PoolID: row.PoolID, Revision: view.Revision, MaxRunners: 1, Review: row.Review, Reason: "enable commissioned first allocation"}
	env := role("enable")
	other := env
	other.CallerFingerprint = receipts[0].BirthClientLeaf
	if _, _, err := s.EnableCommissionedPool(ctx, other, change); err == nil {
		t.Fatal("birth leaf enabled its own cap")
	}
	seq, replay, err := s.EnableCommissionedPool(ctx, env, change)
	if err != nil || replay || seq <= 0 {
		t.Fatalf("enable %v, %v", replay, err)
	}
	again, replay, err := s.EnableCommissionedPool(ctx, env, change)
	if err != nil || !replay || again != seq {
		t.Fatalf("enable lost receipt %v, %v", replay, err)
	}
	after, err := s.ReadFleetScopes(ctx)
	if err != nil || after.Scopes[0].Status != "first_birth_enabled" || after.Scopes[1].Status != "ready_to_enable_first_birth" {
		t.Fatalf("scope isolation %+v %v", after, err)
	}
	state, err := s.ReadBrokerGrantState(ctx)
	if err != nil || len(state.PoolProfiles) != 0 || len(state.NativeDomains) != 0 || len(state.HostBindings) != 0 || len(state.Grants) != 0 {
		t.Fatal("ceiling publication gained native authority", err)
	}
}
