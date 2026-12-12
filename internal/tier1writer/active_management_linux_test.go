package tier1writer

import (
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestActivePolicyAndSizeCatalogReplayCASAndAuthority(t *testing.T) {
	ctx := t.Context()
	f := setupActiveTier1Fixture(t)
	server, transport := startTestWriterServer(t, ctx, f, f.writer1TLS)
	store := server.Store()
	activation, authority, err := store.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	envelope := func(op string) admission.Tier1WriterEnvelope {
		return admission.Tier1WriterEnvelope{OperationID: DeterministicOperationID("manage", op), Generation: authority.Generation, Role: admission.Tier1RoleOperator, CallerFingerprint: activation.Spec.OperatorClientLeaf}
	}
	draft, err := store.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	draft.Groups[0].Name = "Build fleet"
	draft.Groups[0].Limit.Disk = 6144
	drift := draft
	drift.Repositories = append([]admission.BrokerRepositoryPolicy{}, draft.Repositories...)
	drift.Repositories = append(drift.Repositories, admission.BrokerRepositoryPolicy{ID: "a2222222-2222-4222-8222-222222222222", Weight: 1, Pools: []admission.BrokerPoolPolicy{}})
	if _, _, err := store.ReplaceActiveBrokerPolicy(ctx, envelope("scope"), drift); !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("scope expansion %v", err)
	}
	wrong := envelope("role")
	wrong.CallerFingerprint = activation.Spec.AllocatorClientLeaf
	if _, _, err := store.ReplaceActiveBrokerPolicy(ctx, wrong, draft); !errors.Is(err, admission.ErrTier1WriterAuthority) {
		t.Fatalf("wrong peer: %v", err)
	}
	seq, replay, err := store.ReplaceActiveBrokerPolicy(ctx, envelope("saved"), draft)
	if err != nil || replay || seq == 0 {
		t.Fatalf("save seq=%d replay=%v %v", seq, replay, err)
	}
	if _, _, err := store.ReplaceActiveBrokerPolicy(ctx, envelope("stale"), draft); !errors.Is(err, admission.ErrBrokerConflict) {
		t.Fatalf("stale draft: %v", err)
	}
	if seq2, replay, err := store.ReplaceActiveBrokerPolicy(ctx, envelope("saved"), draft); err != nil || !replay || seq2 != seq {
		t.Fatalf("stale replay seq=%d replay=%v %v", seq2, replay, err)
	}
	draft.Groups[0].Name = "Different"
	if _, _, err := store.ReplaceActiveBrokerPolicy(ctx, envelope("saved"), draft); !errors.Is(err, admission.ErrTier1OperationConflict) {
		t.Fatalf("operation collision: %v", err)
	}
	create := admission.ActiveSizeProfileChange{Action: "upsert", Name: "medium", CPUMillis: 2000, RAMMiB: 4096, DiskMiB: 8192}
	seq, replay, err = store.MutateActiveSizeProfile(ctx, envelope("new"), create)
	if err != nil || replay {
		t.Fatalf("create replay=%v %v", replay, err)
	}
	if _, _, err := store.MutateActiveSizeProfile(ctx, envelope("no-version"), create); !errors.Is(err, admission.ErrBrokerConflict) {
		t.Fatalf("upsert without version: %v", err)
	}
	transport.Close()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, _ := startTestWriterServer(t, ctx, f, f.writer1TLS)
	store = restarted.Store()
	if seq2, replay, err := store.MutateActiveSizeProfile(ctx, envelope("new"), create); err != nil || !replay || seq2 != seq {
		t.Fatalf("restart replay seq=%d replay=%v %v", seq2, replay, err)
	}
	profile := func(name string) admission.Profile {
		profiles, err := store.Profiles(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range profiles {
			if p.Name == name {
				return p
			}
		}
		t.Fatalf("missing profile %s", name)
		return admission.Profile{}
	}
	edit := create
	edit.ExpectedUpdatedAt = profile(create.Name).UpdatedAt
	edit.RAMMiB = 8192
	if _, _, err := store.MutateActiveSizeProfile(ctx, envelope("edit"), edit); err != nil {
		t.Fatal(err)
	}
	remove := admission.ActiveSizeProfileChange{Action: "delete", Name: create.Name, ExpectedUpdatedAt: edit.ExpectedUpdatedAt}
	if _, _, err := store.MutateActiveSizeProfile(ctx, envelope("stale-remove"), remove); !errors.Is(err, admission.ErrBrokerConflict) {
		t.Fatalf("stale delete: %v", err)
	}
	remove.ExpectedUpdatedAt = profile(create.Name).UpdatedAt
	if _, _, err := store.MutateActiveSizeProfile(ctx, envelope("remove"), remove); err != nil {
		t.Fatal(err)
	}
	retire := admission.ActiveSizeProfileChange{Action: "retire", Name: "small", Reason: "Superseded", ExpectedUpdatedAt: profile("small").UpdatedAt}
	if _, _, err := store.MutateActiveSizeProfile(ctx, envelope("retire"), retire); err != nil {
		t.Fatal(err)
	}
	if !profile("small").Retired {
		t.Fatal("retirement not visible")
	}
	p := profile("small")
	if len(p.ReferencingPools) != 2 {
		t.Fatalf("retirement lost existing pool mappings: %+v", p)
	}
	env := envelope("fence")
	env.RequestDigest = DeterministicOperationID("request", "fence")
	if _, _, _, err := store.FenceActiveTier1Authority(ctx, env, "stop"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.MutateActiveSizeProfile(ctx, envelope("fenced"), create); !errors.Is(err, admission.ErrTier1NotActivated) {
		t.Fatalf("fenced profile: %v", err)
	}
	if _, _, err := store.ReplaceActiveBrokerPolicy(ctx, envelope("fenced-policy"), draft); !errors.Is(err, admission.ErrTier1NotActivated) {
		t.Fatalf("fenced policy: %v", err)
	}
}
