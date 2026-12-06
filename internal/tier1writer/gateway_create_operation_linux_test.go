//go:build linux

package tier1writer

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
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
	subjects := []admission.Tier1GatewayCreateIdentity{
		{Authority: f.authA, RunnerName: "runner-one", StockCommandDigest: strings.Repeat("a", 64)},
		{Authority: f.authA, RunnerName: "runner-one", StockCommandDigest: strings.Repeat("b", 64)},
	}
	id := admission.Tier1GatewayCreateOperationID(subjects[0].Authority, subjects[0].RunnerName)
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
	id := admission.Tier1GatewayCreateIdentity{Authority: f.authA, RunnerName: "runner-orphaned", StockCommandDigest: strings.Repeat("a", 64)}
	op := admission.Tier1GatewayCreateOperationID(id.Authority, id.RunnerName)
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

func TestGatewayCreateAlternateIDCannotCompeteOrAdoptHistoryAfterReopen(t *testing.T) {
	f := setupActiveTier1Fixture(t)
	s, act := openingGatewayCreateFixture(t, f)
	ctx := t.Context()
	id := admission.Tier1GatewayCreateIdentity{Authority: f.authA, RunnerName: "runner-exact-id", StockCommandDigest: strings.Repeat("a", 64)}
	a := admission.Tier1GatewayCreateOperationID(id.Authority, id.RunnerName)
	if a != DeterministicOperationID("gw-create", id.Authority.Controller+"\x00"+id.Authority.PoolID+"\x00"+id.RunnerName) {
		t.Fatal("gateway CREATE wire operation ID changed")
	}
	b := DeterministicOperationID("fixture", "noncanonical competing operation")
	other, _ := openingGatewayCreateFixture(t, f)
	start := make(chan struct{})
	alternate := make(chan error, 1)
	go func() {
		<-start
		_, err := other.BeginActiveTier1GatewayCreate(ctx, b, 1, act.Spec.GatewayClientLeaf, id)
		alternate <- err
	}()
	close(start)
	_, originalErr := s.BeginActiveTier1GatewayCreate(ctx, a, 1, act.Spec.GatewayClientLeaf, id)
	alternateErr := <-alternate
	if err := errors.Join(s.Close(), other.Close()); err != nil {
		t.Fatal(err)
	}
	if originalErr != nil || !errors.Is(alternateErr, admission.ErrTier1OperationConflict) {
		t.Fatalf("canonical admission=%v, alternate admission=%v", originalErr, alternateErr)
	}

	// Model an already committed canonical A alongside stale pending B from
	// an older, permissive journal. This fixtures journal lookup only; the
	// existing full owner-stack lost-ACK scenario exercises physical proof.
	h, err := stockhandle.New()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]string{"original_handle": h.String()})
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `INSERT INTO tier1_writer_operations
 (operation_id,generation,role,caller_fingerprint,op_kind,request_digest,expected_sequence,state,response_json,response_hash,audit_sequence,created_at,completed_at)
 SELECT ?,generation,role,caller_fingerprint,op_kind,request_digest,expected_sequence,state,response_json,response_hash,audit_sequence,created_at,completed_at
 FROM tier1_writer_operations WHERE operation_id=?`, b, a); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE tier1_writer_operations SET state='committed',response_json=?,response_hash=?,
 audit_sequence=(SELECT max(sequence) FROM audit),completed_at=? WHERE operation_id=?`,
		string(raw), fmt.Sprintf("%x", sha256.Sum256(raw)), time.Now().UTC().Format(time.RFC3339Nano), a); err != nil {
		t.Fatal(err)
	}
	reopened, _ := openingGatewayCreateFixture(t, f)
	defer reopened.Close()
	if _, err := reopened.BeginActiveTier1GatewayCreate(ctx, a, 1, act.Spec.GatewayClientLeaf, id); !errors.Is(err, admission.ErrTier1HistoricalGatewayCreate) {
		t.Fatalf("canonical A not retained historically after reopen: %v", err)
	}
	if _, err := reopened.BeginActiveTier1GatewayCreate(ctx, b, 1, act.Spec.GatewayClientLeaf, id); !errors.Is(err, admission.ErrTier1OperationConflict) {
		t.Fatalf("noncanonical persisted B adopted after reopen: %v", err)
	}
	if err := reopened.ReconcileActiveTier1GatewayCreate(ctx, 1, act.Spec.GatewayClientLeaf, id, h.String()); err != nil {
		t.Fatalf("exact required A history refused or looked up stale B: %v", err)
	}
	h2, err := stockhandle.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.ReconcileActiveTier1GatewayCreate(ctx, 1, act.Spec.GatewayClientLeaf, id, h2.String()); !errors.Is(err, admission.ErrTier1OperationConflict) {
		t.Fatalf("substituted original handle accepted: %v", err)
	}
	var state, response string
	if err := db.QueryRowContext(ctx, "SELECT state,response_json FROM tier1_writer_operations WHERE operation_id=?", b).Scan(&state, &response); err != nil ||
		state != "pending" || response != "{}" {
		t.Fatalf("alternate B was changed: %q %q %v", state, response, err)
	}
}

func TestGatewayCreateJournalRequiresActualWriterIdentityPin(t *testing.T) {
	f := setupActiveTier1Fixture(t)
	unpinned, err := admission.OpenActiveTier1UnactivatedSQLite(t.Context(), f.dbPath, f.idPath)
	if err != nil {
		t.Fatal(err)
	}
	defer unpinned.Close()
	s, act := openingGatewayCreateFixture(t, f)
	defer s.Close()
	id := admission.Tier1GatewayCreateIdentity{Authority: f.authA, RunnerName: "runner-pinned", StockCommandDigest: strings.Repeat("a", 64)}
	op := admission.Tier1GatewayCreateOperationID(id.Authority, id.RunnerName)
	if !unpinned.ActiveTier1WriterBound() {
		t.Fatal("fixture did not open the migrated v33 journal")
	}
	if _, err := unpinned.BeginActiveTier1GatewayCreate(t.Context(), op, 1, act.Spec.GatewayClientLeaf, id); !errors.Is(err, admission.ErrTier1WriterAuthority) {
		t.Fatalf("unbound SQLite handle admitted gateway CREATE: %v", err)
	}
	attempt, err := s.BeginActiveTier1GatewayCreate(t.Context(), op, 1, act.Spec.GatewayClientLeaf, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unpinned.CompleteActiveTier1GatewayCreate(t.Context(), attempt, "unused"); !errors.Is(err, admission.ErrUncertain) {
		t.Fatalf("unbound SQLite handle completed active operation: %v", err)
	}
	if err := unpinned.ReconcileActiveTier1GatewayCreate(t.Context(), 1, act.Spec.GatewayClientLeaf, id, "unused"); !errors.Is(err, admission.ErrTier1WriterAuthority) {
		t.Fatalf("unbound SQLite handle reconciled active operation: %v", err)
	}
}
