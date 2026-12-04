//go:build linux

package tier1writer

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	common "github.com/cloudbase/garm-provider-common/params"
)

func openingGatewayCreateFixture(t *testing.T, f *activeWriterFixture) (*admission.SQLiteStore, admission.Tier1ActivationRecord) {
	t.Helper()
	s, err := admission.OpenActiveTier1WriterSQLite(t.Context(), f.dbPath, f.idPath, f.writer1FP)
	if err != nil {
		t.Fatal(err)
	}
	act, _, err := s.LookupTier1Activation(t.Context())
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	return s, act
}

func TestGatewayCreateDurablySerializesChangedAndIdenticalOperation(t *testing.T) {
	f := setupActiveTier1Fixture(t)
	s, act := openingGatewayCreateFixture(t, f)
	defer s.Close()
	second, _ := openingGatewayCreateFixture(t, f)
	defer second.Close()
	ctx := t.Context()
	id := DeterministicOperationID("fixture-create", "same request id")
	subjects := []admission.Tier1GatewayCreateIdentity{
		{Authority: f.authA, RunnerName: "runner-one", StockCommandDigest: strings.Repeat("a", 64)},
		{Authority: f.authB, RunnerName: "runner-two", StockCommandDigest: strings.Repeat("b", 64)},
	}
	stores := []*admission.SQLiteStore{s, second}
	type result struct {
		index int
		err   error
	}
	start := make(chan struct{})
	out := make(chan result, len(subjects))
	var done sync.WaitGroup
	for i := range len(subjects) {
		done.Add(1)
		go func() {
			defer done.Done()
			<-start
			_, err := stores[i].BeginActiveTier1GatewayCreate(ctx, id, 1, act.Spec.GatewayClientLeaf, subjects[i])
			out <- result{i, err}
		}()
	}
	close(start)
	done.Wait()
	close(out)
	winner, conflict := -1, -1
	for v := range out {
		switch {
		case v.err == nil && winner < 0:
			winner = v.index
		case errors.Is(v.err, admission.ErrTier1OperationConflict) && conflict < 0:
			conflict = v.index
		default:
			t.Fatalf("unexpected second dispatch or non-durable resolution: %+v", v)
		}
	}
	if winner < 0 || conflict < 0 || winner == conflict {
		t.Fatalf("want one admitted request and one changed-payload conflict: %+v %+v", winner, conflict)
	}
	if _, err := stores[conflict].BeginActiveTier1GatewayCreate(ctx, id, 1, act.Spec.GatewayClientLeaf, subjects[winner]); !errors.Is(err, admission.ErrUncertain) {
		t.Fatalf("identical in-flight request was not refused: %v", err)
	}
	altered := subjects[winner]
	altered.StockCommandDigest = strings.Repeat("c", 64)
	if _, err := s.BeginActiveTier1GatewayCreate(ctx, id, 1, act.Spec.GatewayClientLeaf, altered); !errors.Is(err, admission.ErrTier1OperationConflict) {
		t.Fatalf("same target with changed digest was not refused: %v", err)
	}
	if _, err := s.BeginActiveTier1GatewayCreate(ctx, id, 1, act.Spec.OperatorClientLeaf, subjects[winner]); !errors.Is(err, admission.ErrTier1WriterAuthority) {
		t.Fatalf("operator could use gateway journal: %v", err)
	}
	if _, err := s.BeginActiveTier1GatewayCreate(ctx, id, 2, act.Spec.GatewayClientLeaf, subjects[winner]); !errors.Is(err, admission.ErrTier1WriterAuthority) {
		t.Fatalf("unapproved generation could use gateway journal: %v", err)
	}
	st, err := s.InspectActiveTier1Status(ctx)
	if err != nil || st.PendingOperationCount != 1 || st.UnresolvedCreateCount != 0 || st.HeldChargeCount != 0 {
		t.Fatalf("pending marker did not commit before a simulated native side effect: %+v, %v", st, err)
	}
}

func TestGatewayCreateOrphanSurvivesRestartAndBlocksUnprovedRecovery(t *testing.T) {
	f := setupActiveTier1Fixture(t)
	s, act := openingGatewayCreateFixture(t, f)
	ctx := t.Context()
	op := DeterministicOperationID("fixture-create", "lose response before native dispatch")
	id := admission.Tier1GatewayCreateIdentity{Authority: f.authA, RunnerName: "runner-orphaned", StockCommandDigest: strings.Repeat("a", 64)}
	attempt, err := s.BeginActiveTier1GatewayCreate(ctx, op, 1, act.Spec.GatewayClientLeaf, id)
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	restored, _ := openingGatewayCreateFixture(t, f)
	defer restored.Close()
	if _, err := restored.BeginActiveTier1GatewayCreate(ctx, op, 1, act.Spec.GatewayClientLeaf, id); !errors.Is(err, admission.ErrUncertain) {
		t.Fatalf("restart adopted orphan pending operation: %v", err)
	}
	if _, err := restored.CompleteActiveTier1GatewayCreate(ctx, attempt, "not-an-original"); !errors.Is(err, admission.ErrUncertain) {
		t.Fatalf("foreign store completed process-local token: %v", err)
	}
	if err := restored.ReconcileActiveTier1GatewayCreate(ctx, 1, act.Spec.GatewayClientLeaf, id, "not-an-original"); !errors.Is(err, admission.ErrUncertain) {
		t.Fatalf("unproved original paid down a pending operation: %v", err)
	}
	env := admission.Tier1WriterEnvelope{OperationID: DeterministicOperationID("fixture-handover", "pending"),
		Generation: 1, Role: admission.Tier1RoleOperator, CallerFingerprint: act.Spec.OperatorClientLeaf,
		RequestDigest: strings.Repeat("f", 64)}
	if _, _, _, err := restored.PrepareActiveTier1Handover(ctx, env, strings.Repeat("e", 64), 1, f.writer2FP); !errors.Is(err, admission.ErrTier1UnresolvedHandover) {
		t.Fatalf("orphan operation didn't hold writer handover: %v", err)
	}
	st, err := restored.InspectActiveTier1Status(ctx)
	if err != nil || st.PendingOperationCount != 1 || st.State != "pending_outcome" {
		t.Fatalf("orphan status was overwritten: %+v, %v", st, err)
	}
	// No context on a rejected operation may produce another attempt.
	dead, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := restored.BeginActiveTier1GatewayCreate(dead, op, 1, act.Spec.GatewayClientLeaf, id); err == nil {
		t.Fatal("canceled request acquired a dispatch capability")
	}
}

func TestGatewayCreateFingerprintBindsFullStockCommandAndExactAuthority(t *testing.T) {
	os, arch, url := string(common.Linux), string(common.Amd64), "https://stock.invalid/runner-linux-x64.tar.gz"
	authority := admission.StockProviderAuthority{Controller: "controller", PoolID: "pool", ProviderName: "stock",
		ClientFingerprint: strings.Repeat("a", 64)}
	boot := common.BootstrapInstance{Name: "runner-fixture", PoolID: authority.PoolID, Flavor: "small",
		Image: "prebuilt", OSType: common.Linux, OSArch: common.Amd64, JitConfigEnabled: true,
		MetadataURL: "https://stock.invalid/api/metadata", InstanceToken: "not-persisted",
		RepoURL: "https://github.com/example/repo", CallbackURL: "https://stock.invalid/api/callback",
		Tools: []common.RunnerApplicationDownload{{OS: &os, Architecture: &arch, DownloadURL: &url}}}
	a, err := gatewayCreateIdentity(boot, authority)
	if err != nil {
		t.Fatal(err)
	}
	changed := boot
	changed.CallbackURL = "https://stock.invalid/api/changed"
	b, err := gatewayCreateIdentity(changed, authority)
	if err != nil || a == b {
		t.Fatalf("changed callback lost in canonical CREATE identity: %v", err)
	}
	renewed := boot
	renewed.InstanceToken = "rotated-not-persisted"
	c, err := gatewayCreateIdentity(renewed, authority)
	if err != nil || a != c {
		t.Fatalf("renewable credential was included in durable CREATE identity: %v", err)
	}
	authority.PoolID = "different-pool"
	if _, err := gatewayCreateIdentity(boot, authority); err == nil {
		t.Fatal("different pool scope accepted")
	}
}
