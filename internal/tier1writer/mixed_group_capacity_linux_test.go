package tier1writer

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestActiveWriterConcurrentMixedSizeGroup(t *testing.T) {
	ctx := context.Background()
	f := setupTier1PoolSizes(t, "", "bridge", false, false, &admission.Profile{Name: "heavy", CPUMillis: 2000, RAMMiB: 3072, DiskMiB: 6144})
	server, transport := startTestWriterServer(t, ctx, f, f.writer1TLS)
	connect := func(endpoint string) *Client {
		client, err := NewClient(ClientConfig{Endpoint: endpoint, ServerLeafFingerprint: f.writer1FP, ExpectedLineageID: f.lineageID}, f.allocatorTLS)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		return client
	}
	client := connect(transport.URL)
	read := func() PlanningStateResponse {
		state, err := client.ReadPlanningState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	issue := func(state PlanningStateResponse, pool, key string) error {
		profile := state.State.PoolProfiles[pool]
		evidenceAt := time.Now().UTC()
		batch := admission.BrokerGrantBatch{ID: DeterministicOperationID("batch", key), ExpectedSequence: state.State.Sequence, PolicyRevision: state.State.Policy.Revision, EvidenceNotBefore: &evidenceAt,
			Grants: []admission.BrokerGrantSpec{{Authority: profile.Authority, Host: "host-a", HostBindingSequence: f.hostBindingSeq, Resources: profile.Resources, Execution: profile.Execution, ExpiresAt: evidenceAt.Add(time.Minute)}}}
		_, err := client.IssueGrants(ctx, DeterministicOperationID("issue", key), state.Generation, batch)
		return err
	}
	activation, auth, err := server.Store().LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	subEnv := func(key string) admission.Tier1WriterEnvelope {
		return admission.Tier1WriterEnvelope{OperationID: DeterministicOperationID("scaling-group", key), Generation: auth.Generation, Role: admission.Tier1RoleOperator, CallerFingerprint: activation.Spec.OperatorClientLeaf}
	}
	const subID = "8494e95b-8485-4347-b258-2a03550fabee"
	draft := read().State.Policy
	draft.Groups = append(draft.Groups, admission.ServerGroup{ID: subID, ParentID: draft.Groups[0].ID, Name: "Small builds", Hosts: []string{"host-a"}, Repositories: []string{}, Pools: []string{f.poolA}, Limit: draft.Groups[0].Limit, ProfileLimits: map[string]int64{"small": 1}})
	seq, replay, err := server.Store().ReplaceActiveBrokerPolicy(ctx, subEnv("add"), draft)
	if err != nil || replay || seq <= 0 {
		t.Fatalf("subgroup add: %d %t %v", seq, replay, err)
	}
	if repeated, replay, err := server.Store().ReplaceActiveBrokerPolicy(ctx, subEnv("add"), draft); err != nil || !replay || repeated != seq {
		t.Fatalf("subgroup replay: %d %t %v", repeated, replay, err)
	}
	moveMember := func(pool, host, key string) (int64, bool, error) {
		policy := read().State.Policy
		policy.Groups[1].Pools = []string{pool}
		policy.Groups[1].Hosts = []string{host}
		return server.Store().ReplaceActiveBrokerPolicy(ctx, subEnv(key), policy)
	}
	if _, _, err := moveMember(f.poolA, "not-enrolled", "unknown host"); !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("unknown nested host: %v", err)
	}
	if _, _, err := moveMember(f.poolB, "host-a", "move eligible pool"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := moveMember(f.poolA, "host-a", "restore eligible pool"); err != nil {
		t.Fatal(err)
	}
	initial := read()
	type result struct {
		pool string
		err  error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, pool := range []string{f.poolA, f.poolB} {
		wg.Go(func() { <-start; results <- result{pool, issue(initial, pool, "race-"+pool)} })
	}
	close(start)
	wg.Wait()
	close(results)
	var lost string
	wins := 0
	for r := range results {
		if r.err == nil {
			wins++
			continue
		}
		if !errors.Is(r.err, ErrConflict) && !errors.Is(r.err, ErrDenied) {
			t.Fatal(r.err)
		}
		lost = r.pool
	}
	if wins != 1 {
		t.Fatalf("expected one winner under sequence CAS, got %d", wins)
	}
	if err := issue(read(), lost, "replanned"); err != nil {
		t.Fatal(err)
	}
	// A policy reduction issued through the operator's writer envelope keeps
	// the admitted obligations and refuses further growth on either side.
	held := read()
	if charged, ok := held.State.Policy.GroupCharges(held.State.Allocated); !ok || charged[subID] != held.State.PoolProfiles[f.poolA].Resources || charged[draft.Groups[0].ID] != held.State.Allocated.Global {
		t.Fatalf("mixed nested group charges: %+v", charged)
	}
	busy := held.State.Policy
	busy.Groups = append([]admission.ServerGroup{}, busy.Groups[:1]...)
	if _, _, err := server.Store().ReplaceActiveBrokerPolicy(ctx, subEnv("busy removal"), busy); !errors.Is(err, admission.ErrGroupMembership) {
		t.Fatalf("moved a charged group: %v", err)
	}
	setDisk := func(limit int64, key string) {
		draft := read().State.Policy
		draft.Groups[0].Limit.Disk = limit
		env := admission.Tier1WriterEnvelope{OperationID: DeterministicOperationID("limit", key), Generation: auth.Generation, Role: admission.Tier1RoleOperator, CallerFingerprint: activation.Spec.OperatorClientLeaf}
		if _, _, err := server.Store().ReplaceActiveBrokerPolicy(ctx, env, draft); err != nil {
			t.Fatal(err)
		}
	}
	setDisk(1000, "reduce")
	reduced := read()
	if reduced.State.Allocated.Global != held.State.Allocated.Global || len(reduced.State.Grants) != 2 {
		t.Fatalf("reduction changed held work: %+v", reduced.State.Allocated)
	}
	if err := issue(reduced, f.poolA, "disk-lowered"); !errors.Is(err, ErrDenied) {
		t.Fatalf("lowered disk limit: %v", err)
	}
	setDisk(held.State.Policy.Groups[0].Limit.Disk, "restore")
	// One smaller runner still fits, but the heavy profile already reached its group quota.
	before := read()
	if err := issue(before, f.poolB, "second-heavy"); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected size ceiling, got %v", err)
	}
	if err := issue(before, f.poolA, "subgroup-size-limit"); !errors.Is(err, ErrDenied) {
		t.Fatalf("subdivision limit: %v", err)
	}
	raised := read().State.Policy
	raised.Groups[1].ProfileLimits = map[string]int64{"small": 2}
	if _, _, err := server.Store().ReplaceActiveBrokerPolicy(ctx, subEnv("raise"), raised); err != nil {
		t.Fatal(err)
	}
	if err := issue(read(), f.poolA, "second-small"); err != nil {
		t.Fatal(err)
	}
	transport.Close()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	_, afterRestart := startTestWriterServer(t, ctx, f, f.writer1TLS)
	client = connect(afterRestart.URL)
	persisted := read()
	expected := admission.Resources{CPU: 4000, RAM: 5120, Disk: 14336, Runners: 3}
	if persisted.State.Allocated.Global != expected || len(persisted.State.Grants) != 3 {
		t.Fatalf("after restart: %+v", persisted.State.Allocated)
	}
	if err := issue(persisted, f.poolA, "over-capacity"); !errors.Is(err, ErrDenied) {
		t.Fatalf("unexpected admission after restart: %v", err)
	}
	if after := read(); after.State.Sequence != persisted.State.Sequence || after.State.Allocated.Global != expected {
		t.Fatalf("failed grant changed durable charge: %+v", after.State.Allocated)
	}
}
