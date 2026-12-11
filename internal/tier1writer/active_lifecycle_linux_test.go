package tier1writer

import (
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestActiveRepositoryAndHostLifecycleOriginalReceiptAndRecovery(t *testing.T) {
	ctx := t.Context()
	f := setupActiveTier1Fixture(t)
	server, transport := startTestWriterServer(t, ctx, f, f.writer1TLS)
	store := server.Store()
	act, authority, err := store.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	env := func(op string) admission.Tier1WriterEnvelope {
		return admission.Tier1WriterEnvelope{
			OperationID: DeterministicOperationID("operator-lifecycle", op), Generation: authority.Generation,
			Role: admission.Tier1RoleOperator, CallerFingerprint: act.Spec.OperatorClientLeaf}
	}
	capacity := func() admission.SQLiteSnapshot {
		t.Helper()
		v, e := store.ReadSnapshot(ctx)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	policy, err := store.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	host := act.Spec.Scopes[0].Host
	change := admission.PolicyChange{Action: "host_mode", Target: host, Mode: "draining", Revision: admission.PolicyRevision(capacity().Config), Reason: "scheduled maintenance"}
	ready := capacity().Ready
	seq, replay, err := store.MutateActiveHost(ctx, env("drain"), change)
	if err != nil || replay || seq == 0 {
		t.Fatalf("drain seq=%d replay=%v err=%v", seq, replay, err)
	}
	if v := capacity(); v.Ready != ready || v.Config.Hosts[host].Mode != "draining" {
		t.Fatalf("unexpected readiness or mode: %+v", v.Config.Hosts[host])
	}
	if next, replay, err := store.MutateActiveHost(ctx, env("drain"), change); err != nil || !replay || next != seq {
		t.Fatalf("drain replay: %d %v %v", next, replay, err)
	}
	change.Revision = admission.PolicyRevision(capacity().Config)
	change.Mode = "enabled"
	if _, _, err := store.MutateActiveHost(ctx, env("resume"), change); err != nil {
		t.Fatalf("verified host resume: %v", err)
	}
	change.Revision = admission.PolicyRevision(capacity().Config)
	change.Mode = ""
	change.Action = "host_budget"
	budget := capacity().Config.Hosts[host].Budget
	lower := budget
	lower.Runners--
	change.Budget = &lower
	if _, _, err := store.MutateActiveHost(ctx, env("reserve"), change); err != nil {
		t.Fatalf("headroom: %v", err)
	}
	change.Revision = admission.PolicyRevision(capacity().Config)
	over := budget
	over.Runners++
	change.Budget = &over
	if _, _, err := store.MutateActiveHost(ctx, env("over"), change); !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("commissioned limit enlarged: %v", err)
	}
	change.Budget = &budget
	if _, _, err := store.MutateActiveHost(ctx, env("restore"), change); err != nil {
		t.Fatalf("restore budget: %v", err)
	}
	pause := admission.ActiveRepositoryChange{Action: "pause", RepositoryID: f.repoA, Revision: policy.Revision, Reason: "maintenance"}
	seq, replay, err = store.MutateActiveRepository(ctx, env("pause"), pause)
	if err != nil || replay || seq == 0 {
		t.Fatalf("pause: %d %v %v", seq, replay, err)
	}
	transport.Close()
	server.Close()
	server, _ = startTestWriterServer(t, ctx, f, f.writer1TLS)
	store = server.Store()
	original, err := store.ReadFleetPolicyReceipt(ctx, authority.Generation, act.Spec.OperatorClientLeaf, env("pause").OperationID)
	if err != nil || original.Kind != "mutate_repository_claims" || original.AuditSequence != seq {
		t.Fatalf("original after restart: %+v %v", original, err)
	}
	status, err := store.ReadRepositoryLifecycle(ctx, f.repoA)
	if err != nil || !status.ClaimsPaused || status.ResumeLimits == nil {
		t.Fatalf("saved limits: %+v %v", status, err)
	}
	pause.Action = "resume"
	pause.Revision = status.PolicyRevision
	if _, _, err := store.MutateActiveRepository(ctx, env("resume-repo"), pause); err != nil {
		t.Fatal(err)
	}
	pause.Action = "unlink"
	pause.Revision++
	if _, _, err := store.MutateActiveRepository(ctx, env("unlink"), pause); !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("removed a commissioned scope: %v", err)
	}
}
