package garmmanagement

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

type enableReviewFixture struct{}

func (enableReviewFixture) Review(context.Context, int64) (demandrepair.RepositoryReview, error) {
	return demandrepair.RepositoryReview{}, errors.New("no review in this test")
}

// The post-promotion enable intent is durable, restart-safe and idempotent: it
// captures the pool scope and the committed membership digest, stays pending
// with no upstream dispatch, and a repeated identical record returns the prior
// record instead of a second entry.
func TestRecordStockRepositoryPoolEnableIsDurableAndIdempotent(t *testing.T) {
	remote := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected upstream call %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer remote.Close()
	trust := x509.NewCertPool()
	trust.AddCert(remote.Certificate())
	client, e := garmapi.NewManagement(garmapi.ManagementConfig{Endpoint: remote.URL, Token: "fixture-enable-intent-token", Trust: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS12}, Providers: []string{"capacity"}, AllowWrites: true, AllowStockRepositoryEnrollment: true, AllowStockDisabledPoolCreation: true})
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	const group = "11111111-2222-4333-8444-555555555555"
	const controller = "55555555-2222-4333-8444-555555555555"
	writer, e := NewStockRepositoryWriter(client, enableReviewFixture{}, garmapi.StockRepositoryRecipe{ControllerID: controller, CredentialID: 3, CredentialName: "fixture-app", EndpointName: "github.com"}, fingerprint, fingerprint, func(context.Context) (string, error) { return "hook", nil })
	if e != nil {
		t.Fatal(e)
	}
	spec := nativeStageSpec()
	spec.TemplateID = 43
	if e = writer.SetPoolRecipe(StockRepositoryPoolRecipe{Spec: spec, GroupID: group}); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(privateJournalDir(t), "enable-intent.db")
	j, e := InitializeJournal(path)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	m, e := New(writer, j)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	proof := StockRepositoryPoolProof{RepositoryID: repoID, PoolID: poolID, GroupID: group, StageRequestID: "44444444-2222-4333-8444-555555555555"}
	proof.Existing = true
	const membership = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	if _, err := m.RecordStockRepositoryPoolEnable(ctx, proof, membership, 3); !errors.Is(err, ErrStagedPoolObservation) {
		t.Fatal("missing confirmed budget stage accepted", err)
	}
	// Seed only a canonical confirmed budget row; this test is entirely local
	// and recording an activation intent never contacts the provider.
	budget := stagedStockBudget{"stock-disabled-budget-stage-v1", proof, 2, writer.ManagementIdentity(), j.Lineage()}
	id := stagedStockBudgetKey(proof.StageRequestID)
	expected := repositoryDigest(struct{ Pool StockRepositoryPoolProof }{proof})
	hash, err := requestHash(id, proof.RepositoryID, expected, "repository", stageBudgetReason, budget)
	if err != nil {
		t.Fatal(err)
	}
	raw := encoded(budget)
	ts := timestamp()
	if _, err = j.db.Exec("INSERT INTO intents(request_id,request_hash,kind,target,expected,reason,role,before_json,desired_json,state,result_json,created_at,updated_at) VALUES(?,?,'repository',?,?,?,'management',?,?,'confirmed',?,?,?)", id, hash, proof.RepositoryID, expected, stageBudgetReason, encoded(struct{}{}), raw, raw, ts, ts); err != nil {
		t.Fatal(err)
	}
	wrong := proof
	wrong.Existing = false
	if _, err = m.RecordStockRepositoryPoolEnable(ctx, wrong, membership, 3); !errors.Is(err, ErrStagedPoolObservation) {
		t.Fatal("lost existing-pool provenance accepted", err)
	}
	if _, err = m.RecordStockRepositoryPoolEnable(ctx, proof, membership, 2); !errors.Is(err, ErrStagedPoolObservation) {
		t.Fatal("unadvanced policy revision accepted", err)
	}
	intent, e := m.RecordStockRepositoryPoolEnable(ctx, proof, membership, 3)
	if e != nil {
		t.Fatal(e)
	}
	if intent.State != "pending" || intent.Kind != "pool" || intent.Target != poolID {
		t.Fatal("unexpected enable intent", intent)
	}
	if intent.RequestID != stockRepositoryPoolEnableKey(proof.StageRequestID) {
		t.Fatal("enable intent is not keyed to the stage", intent.RequestID)
	}
	var record stagedStockPoolEnable
	if e = json.Unmarshal(intent.Desired, &record); e != nil || record.Protocol != "stock-repository-pool-enable-v1" || record.Proof != proof || record.Membership != membership || record.PolicyRevision != 3 || record.JournalLineage != j.Lineage() {
		t.Fatal("enable intent does not capture the committed scope", record, e)
	}
	status, e := m.Status(ctx)
	if e != nil || !status.WriteBlocked || len(status.Pending) != 1 || status.Pending[0].RequestID != intent.RequestID {
		t.Fatal("enable intent does not hold the unresolved write slot", status, e)
	}
	// The identical record returns the prior durable record: no double-entry.
	again, e := m.RecordStockRepositoryPoolEnable(ctx, proof, membership, 3)
	if e != nil || again.RequestID != intent.RequestID || again.Sequence != intent.Sequence || again.CreatedAt != intent.CreatedAt {
		t.Fatal("duplicate enable intent was not idempotent", again, e)
	}
	history, e := j.History(ctx, 0, 10)
	if e != nil || len(history) != 2 || (history[0].RequestID != intent.RequestID && history[1].RequestID != intent.RequestID) {
		t.Fatal("duplicate enable intent double-entered", history, e)
	}
	audited := 0
	if e = j.db.QueryRow("SELECT count(*) FROM audit WHERE request_id=? AND kind='repository_pool_enable_intended'", intent.RequestID).Scan(&audited); e != nil || audited != 1 {
		t.Fatal("enable intent audit missing or duplicated", audited, e)
	}
	// A changed record for the same stage conflicts instead of replacing the
	// pending intent, and a different stage stays blocked behind the slot.
	if _, e = m.RecordStockRepositoryPoolEnable(ctx, proof, strings.Repeat("d", 64), 3); !errors.Is(e, ErrRequestConflict) {
		t.Fatal("changed enable record accepted", e)
	}
	otherStage := proof
	otherStage.StageRequestID = "66666666-2222-4333-8444-555555555555"
	if _, e = m.RecordStockRepositoryPoolEnable(ctx, otherStage, membership, 3); !errors.Is(e, ErrBlocked) {
		t.Fatal("second unresolved write accepted", e)
	}
	// Garbage scope or digest is refused before touching the journal.
	badGroup := proof
	badGroup.GroupID = "77777777-2222-4333-8444-555555555555"
	if _, e = m.RecordStockRepositoryPoolEnable(ctx, badGroup, membership, 3); !errors.Is(e, garmapi.ErrManagementUnsafe) {
		t.Fatal("mismatched group accepted", e)
	}
	if _, e = m.RecordStockRepositoryPoolEnable(ctx, proof, "not-a-digest", 3); !errors.Is(e, garmapi.ErrManagementUnsafe) {
		t.Fatal("invalid membership digest accepted", e)
	}
	// Restart: the pending intent survives and the identical record still
	// returns the prior row with no double-entry.
	j2, e := OpenJournal(path, j.Lineage())
	if e != nil {
		t.Fatal(e)
	}
	defer j2.Close()
	restarted, e := New(writer, j2)
	if e != nil {
		t.Fatal(e)
	}
	replayed, e := restarted.RecordStockRepositoryPoolEnable(ctx, proof, membership, 3)
	if e != nil || replayed.RequestID != intent.RequestID || replayed.Sequence != intent.Sequence || replayed.State != "pending" {
		t.Fatal("restart did not return the prior enable intent", replayed, e)
	}
	history, e = j2.History(ctx, 0, 10)
	if e != nil || len(history) != 2 {
		t.Fatal("restart duplicated the enable intent", history, e)
	}
}
