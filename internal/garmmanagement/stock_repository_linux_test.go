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
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

type stockReviewFixture struct{ renamed atomic.Bool }

func (f *stockReviewFixture) Review(_ context.Context, id int64) (demandrepair.RepositoryReview, error) {
	name := ".github"
	if f.renamed.Load() {
		name = "renamed"
	}
	return demandrepair.RepositoryReview{Repository: demandrepair.InstallationRepository{ID: id, OwnerID: 44, Owner: "example", Name: name}}, nil
}

func TestStockRepositoryEnrollmentAndPoolOnDisposableTLS(t *testing.T) {
	const garmToken = "fixture-only-garm-management-token"
	const hook = "fixture-only-webhook-do-not-log"
	const controller = "55555555-2222-4333-8444-555555555555"
	const group = "11111111-2222-4333-8444-555555555555"
	for _, mode := range []string{"ok", "known duplicate", "lost ACK", "malformed ACK", "readback failed", "confirmed row missing", "confirmed row unavailable", "confirmed UUID mismatch", "credential mismatch", "rename", "predispatch", "adopt", "adopt missing receipt", "adopt enabled", "adopt wrong owner", "adopt changed label", "identity changed during repository readback", "identity changed during pool readback", "validated pool ACK", "lost pool ACK", "malformed pool ACK", "legacy pool ACK", "pending pool ACK", "binding changed during ACK recovery", "lineage changed during ACK recovery"} {
		t.Run(mode, func(t *testing.T) {
			var mu sync.Mutex
			repoPosts, poolPosts, repoReads, poolReads := 0, 0, 0, 0
			poolGetStatus := 0
			var onPoolRead func() error
			badPoolReadback := false
			statusAfterConfirm := 0
			changeOnRepoRead, changeOnPoolRead := false, false
			fr := &stockReviewFixture{}
			canRead := mode != "readback failed"
			endpoint := map[string]any{"name": "github.com", "endpoint_type": "github", "base_url": "https://github.com", "api_base_url": "https://api.github.com"}
			credentials := map[string]any{"id": 3, "name": "fixture-app", "auth-type": "app", "forge_type": "github", "endpoint": endpoint}
			repository := map[string]any{"id": repoID, "owner": "example", "name": ".github", "credentials_name": "fixture-app", "credentials_id": 3, "credentials": credentials, "endpoint": endpoint, "agent_mode": false, "pool_balancing_type": "roundrobin"}
			pool := map[string]any{"id": poolID, "repo_id": repoID, "provider_name": "capacity", "max_runners": 2, "min_idle_runners": 0, "enabled": false, "generation": 1, "image": "linux", "flavor": "small", "os_type": "linux", "os_arch": "amd64", "enable_shell": false, "extra_specs": map[string]any{}, "tags": []any{map[string]any{"name": "linux"}}, "template_id": 43, "endpoint": endpoint}
			f := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.Header.Get("Authorization") != "Bearer "+garmToken {
					t.Error("unexpected GARM authentication")
					w.WriteHeader(401)
					return
				}
				var output any
				switch r.Method + " " + r.URL.Path {
				case "GET /api/v1/controller":
					output = map[string]any{"controller_id": controller, "version": "v0.2.2"}
				case "GET /api/v1/github/credentials/3":
					output = credentials
					if mode == "credential mismatch" {
						output = map[string]any{"id": 3, "name": "different-app", "auth-type": "app", "forge_type": "github", "endpoint": endpoint}
					}
				case "GET /api/v1/repositories":
					q := r.URL.Query()
					if q.Get("owner") != "example" || q.Get("name") != ".github" || q.Get("endpoint") != "github.com" {
						t.Error("unscoped duplicate preflight")
					}
					if mode == "known duplicate" {
						output = []any{repository}
					} else {
						output = []any{}
					}
				case "POST /api/v1/repositories":
					repoPosts++
					var body map[string]any
					if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 7 || body["owner"] != "example" || body["name"] != ".github" ||
						body["credentials_name"] != "fixture-app" || body["webhook_secret"] != hook || body["pool_balancer_type"] != "roundrobin" ||
						body["forge_type"] != "github" || body["agent_mode"] != false {
						t.Error("wrong stock repository write")
					}
					output = repository
					if mode == "lost ACK" {
						w.WriteHeader(503)
						return
					}
					if mode == "malformed ACK" {
						output = map[string]any{"id": repoID}
					}
				case "GET /api/v1/repositories/" + repoID:
					if changeOnRepoRead {
						fr.renamed.Store(true)
					}
					repoReads++
					if statusAfterConfirm != 0 {
						if statusAfterConfirm != http.StatusOK {
							w.WriteHeader(statusAfterConfirm)
							return
						}
						different := make(map[string]any)
						for k, v := range repository {
							different[k] = v
						}
						different["id"] = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
						output = different
						break
					}
					if !canRead {
						w.WriteHeader(503)
						return
					}
					output = repository
				case "POST /api/v1/repositories/" + repoID + "/pools":
					poolPosts++
					var body map[string]any
					if json.NewDecoder(r.Body).Decode(&body) != nil || body["enabled"] != false || body["min_idle_runners"] != float64(0) || body["template_id"] != float64(43) || body["enable_shell"] != false {
						t.Error("stock pool was not created with safe disabled zero-idle settings")
					}
					output = pool
					switch mode {
					case "lost pool ACK":
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					case "malformed pool ACK":
						output = map[string]any{"id": poolID}
					}
				case "GET /api/v1/repositories/" + repoID + "/pools/" + poolID:
					poolReads++
					if poolGetStatus != 0 {
						w.WriteHeader(poolGetStatus)
						return
					}
					if onPoolRead != nil {
						f := onPoolRead
						onPoolRead = nil
						if err := f(); err != nil {
							t.Error(err)
							w.WriteHeader(http.StatusInternalServerError)
							return
						}
					}
					if badPoolReadback {
						changed := make(map[string]any)
						for k, v := range pool {
							changed[k] = v
						}
						changed["enabled"] = true
						output = changed
						break
					}
					if changeOnPoolRead {
						fr.renamed.Store(true)
					}
					if mode == "adopt enabled" {
						pool["enabled"] = true
					}
					if mode == "adopt wrong owner" {
						pool["repo_id"] = "33333333-1111-4111-8111-333333333333"
					}
					if mode == "adopt changed label" {
						pool["tags"] = []any{map[string]any{"name": "unapproved"}}
					}
					output = pool
				default:
					t.Errorf("unexpected route %s %s", r.Method, r.URL.Path)
					w.WriteHeader(404)
					return
				}
				_ = json.NewEncoder(w).Encode(output)
			}))
			defer f.Close()
			trust := x509.NewCertPool()
			trust.AddCert(f.Certificate())
			client, e := garmapi.NewManagement(garmapi.ManagementConfig{Endpoint: f.URL, Token: garmToken, Trust: &tls.Config{RootCAs: trust}, Providers: []string{"capacity"}, AllowWrites: true, AllowStockRepositoryEnrollment: true, AllowStockDisabledPoolCreation: true})
			if e != nil {
				t.Fatal(e)
			}
			defer client.Close()
			missingSecret := mode == "predispatch"
			wr, e := NewStockRepositoryWriter(client, fr, garmapi.StockRepositoryRecipe{ControllerID: controller, CredentialID: 3, CredentialName: "fixture-app", EndpointName: "github.com"}, fingerprint, fingerprint, func(context.Context) (string, error) {
				if missingSecret {
					return "", errors.New("unavailable")
				}
				return hook, nil
			})
			if e != nil {
				t.Fatal(e)
			}
			spec := nativeStageSpec()
			spec.TemplateID = 43
			if e = wr.SetPoolRecipe(StockRepositoryPoolRecipe{Spec: spec, GroupID: group}); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(privateJournalDir(t), "new-stock-repo.db")
			j, e := InitializeJournal(path)
			if e != nil {
				t.Fatal(e)
			}
			defer j.Close()
			m, e := New(wr, j)
			if e != nil {
				t.Fatal(e)
			}
			ctx := context.Background()
			review, e := m.ReviewStockRepository(ctx, 42)
			if e != nil || review.GitHubRepositoryID != "42" || review.GroupID != group || !review.PoolStagingAvailable {
				t.Fatal(review, e)
			}
			wantReadiness := stockReviewReady
			switch mode {
			case "predispatch":
				wantReadiness = stockReviewSecretUnavailable
			case "known duplicate":
				wantReadiness = stockReviewDuplicate
			case "credential mismatch":
				wantReadiness = stockReviewGarmUnavailable
			}
			if review.Readiness != wantReadiness || repoPosts+poolPosts != 0 {
				t.Fatal("bad read-only preflight", review)
			}
			if mode == "rename" {
				fr.renamed.Store(true)
			}
			if mode == "adopt missing receipt" {
				wr.pool.Existing = &StockExistingPoolSelection{42, repoID, poolID}
				existing, e := m.ReviewStockRepository(ctx, 42)
				if e != nil || existing.Readiness != stockReviewExistingUnconfirmed {
					t.Fatal(existing, e)
				}
				if _, e = m.ConfirmStockRepository(ctx, 42, existing.Revision, false); e == nil {
					t.Fatal("missing receipt was allowed to register")
				}
				if _, e = m.StageStockRepositoryPool(ctx, 42, existing.Revision, false); !errors.Is(e, ErrBlocked) {
					t.Fatal("adoption guessed without origin receipt", e)
				}
				mu.Lock()
				if repoPosts+poolPosts != 0 {
					t.Fatal("missing receipt sent remote write")
				}
				mu.Unlock()
				return
			}
			fresh, e := m.ConfirmStockRepository(ctx, 42, review.Revision, false)
			switch mode {
			case "adopt", "adopt enabled", "adopt wrong owner", "adopt changed label":
				if e != nil || !fresh.StockBindingObserved {
					t.Fatal(fresh, e)
				}
				// Simulate restart after operator sets the exact selection; the
				// prior registration journal must preserve eligibility.
				writer, e := NewStockRepositoryWriter(client, fr, garmapi.StockRepositoryRecipe{ControllerID: controller, CredentialID: 3, CredentialName: "fixture-app", EndpointName: "github.com"}, fingerprint, fingerprint, func(context.Context) (string, error) { return hook, nil })
				if e != nil {
					t.Fatal(e)
				}
				if e = writer.SetPoolRecipe(StockRepositoryPoolRecipe{Spec: spec, GroupID: group, Existing: &StockExistingPoolSelection{42, repoID, poolID}}); e != nil {
					t.Fatal(e)
				}
				restarted, e := New(writer, j)
				if e != nil {
					t.Fatal(e)
				}
				newReview, e := restarted.ReviewStockRepository(ctx, 42)
				if e != nil || newReview.ExistingPoolID != poolID || newReview.Revision == review.Revision || newReview.Readiness != stockReviewAcknowledged {
					t.Fatal(newReview, e)
				}
				if _, e = restarted.StageStockRepositoryPool(ctx, 42, review.Revision, false); !errors.Is(e, garmapi.ErrManagementConflict) {
					t.Fatal("stale selection applied", e)
				}
				if replay, e := restarted.ConfirmStockRepository(ctx, 42, newReview.Revision, false); e != nil || replay != fresh {
					t.Fatal("prior registration lost", replay, e)
				}
				if _, e = restarted.StageStockRepositoryPool(ctx, 42, newReview.Revision, true); !errors.Is(e, ErrStagedPoolObservation) {
					t.Fatal("observation unexpectedly staged a pool", e)
				}
				scoped, e := client.StockExistingRepositoryPoolScope(repoID)
				if e != nil || scoped.DisabledPoolCreationEnabled() || scoped.StockRepositoryEnrollmentEnabled() {
					t.Fatal("selection scope isn't read only", e)
				}
				if _, e = scoped.PostDisabledRepoPool(ctx, repoID, fingerprint, spec); !errors.Is(e, garmapi.ErrManagementDisabled) {
					t.Fatal("existing selection scope can write", e)
				}
				if _, e = client.Repository(ctx, repoID); !errors.Is(e, garmapi.ErrManagementUnsafe) {
					t.Fatal("normal GARM scope widened", e)
				}
				selected, e := restarted.StageStockRepositoryPool(ctx, 42, newReview.Revision, false)
				if mode != "adopt" {
					if !errors.Is(e, ErrStagedPoolObservation) {
						t.Fatal("invalid pool selected", selected, e)
					}
				} else {
					want := StockRepositoryPoolProof{RepositoryID: repoID, PoolID: poolID, GroupID: group, StageRequestID: stagedRepositoryPoolKey(fresh), Existing: true}
					if e != nil || selected != want {
						t.Fatal(selected, e)
					}
					again, e := restarted.StageStockRepositoryPool(ctx, 42, newReview.Revision, true)
					if e != nil || again != want {
						t.Fatal("stage not observed on retry", again, e)
					}
					if e = restarted.RecordStockRepositoryBudget(ctx, again, 2); e != nil {
						t.Fatal(e)
					}
					if e = restarted.WithReviewedStockBudget(ctx, 42, newReview.Revision, func(target admission.RepositoryPoolTarget) error {
						if !target.ExistingPool || target.Repository != repoID || target.Pool != poolID || target.StagedRevision != 2 || target.Journal != j.Lineage() {
							t.Fatal(target)
						}
						return nil
					}); e != nil {
						t.Fatal(e)
					}
					// A later switch back to the create mode may not replace
					// an adopted pool with a second enabled or disabled row.
					if _, e = m.StageStockRepositoryPool(ctx, 42, review.Revision, false); !errors.Is(e, ErrRequestConflict) {
						t.Fatal("adoption did not fence pool creation", e)
					}
				}
			case "ok":
				if e != nil || fresh.RepositoryID != repoID || !fresh.Confirmed || !fresh.StockBindingObserved {
					t.Fatal(fresh, e)
				}
				replay, e := m.ConfirmStockRepository(ctx, 42, review.Revision, false)
				if e != nil || replay != fresh {
					t.Fatal(replay, e)
				}
				if _, e = client.Repository(ctx, repoID); !errors.Is(e, garmapi.ErrManagementUnsafe) {
					t.Fatal("normal write scope widened", e)
				}
				staged, e := m.StageStockRepositoryPool(ctx, 42, review.Revision, false)
				if e != nil || staged != (StockRepositoryPoolProof{RepositoryID: repoID, PoolID: poolID, GroupID: group, StageRequestID: stagedRepositoryPoolKey(fresh)}) {
					t.Fatal(staged, e)
				}
				if e = m.WithReviewedStockBudget(ctx, 42, review.Revision, func(admission.RepositoryPoolTarget) error { t.Fatal("unstaged pool accepted"); return nil }); e == nil {
					t.Fatal("missing group stage accepted")
				}
				if e = m.RecordStockRepositoryBudget(ctx, staged, 3); e != nil {
					t.Fatal(e)
				}
				if e = m.RecordStockRepositoryBudget(ctx, staged, 3); e != nil {
					t.Fatal("stage replay", e)
				}
				j2, e := OpenJournal(path, j.Lineage())
				if e != nil {
					t.Fatal(e)
				}
				defer j2.Close()
				againM, e := New(wr, j2)
				if e != nil {
					t.Fatal(e)
				}
				if e = againM.RecordStockRepositoryBudget(ctx, staged, 3); e != nil {
					t.Fatal("stage not durable", e)
				}
				altered := staged
				altered.PoolID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
				if e = m.RecordStockRepositoryBudget(ctx, altered, 3); e == nil {
					t.Fatal("unproven pool accepted")
				}
				observed, e := m.StageStockRepositoryPool(ctx, 42, review.Revision, true)
				if e != nil || observed != staged {
					t.Fatal(observed, e)
				}
				again, e := m.StageStockRepositoryPool(ctx, 42, review.Revision, false)
				if e != nil || again != staged {
					t.Fatal(again, e)
				}
			case "validated pool ACK", "lost pool ACK", "malformed pool ACK", "legacy pool ACK", "pending pool ACK", "binding changed during ACK recovery", "lineage changed during ACK recovery":
				if e != nil || !fresh.Confirmed {
					t.Fatal(fresh, e)
				}
				mu.Lock()
				poolGetStatus = http.StatusServiceUnavailable
				mu.Unlock()
				proof, err := m.StageStockRepositoryPool(ctx, 42, review.Revision, false)
				if !errors.Is(err, ErrOutcomeUnknown) || proof != (StockRepositoryPoolProof{}) {
					t.Fatal("first failed stage must stay held", proof, err)
				}
				stageKey := stagedRepositoryPoolKey(fresh)
				markers := 0
				if err = j.db.QueryRow("SELECT count(*) FROM audit WHERE request_id=? AND kind='stock_repository_disabled_pool_ack_validated'", stageKey).Scan(&markers); err != nil {
					t.Fatal(err)
				}
				if want := (mode != "lost pool ACK" && mode != "malformed pool ACK"); (markers == 1) != want || markers > 1 {
					t.Fatalf("wrong validated ACK evidence: markers=%d, want=%v", markers, want)
				}
				if mode == "legacy pool ACK" {
					if _, err = j.db.Exec("DELETE FROM audit WHERE request_id=? AND kind='stock_repository_disabled_pool_ack_validated'", stageKey); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "pending pool ACK" {
					if _, err = j.db.Exec("UPDATE intents SET state='pending' WHERE request_id=?", stageKey); err != nil {
						t.Fatal(err)
					}
				}
				j2, err := OpenJournal(path, j.Lineage())
				if err != nil {
					t.Fatal(err)
				}
				defer j2.Close()
				restarted, err := New(wr, j2)
				if err != nil {
					t.Fatal(err)
				}
				mu.Lock()
				gets := poolReads
				poolGetStatus = 0
				mu.Unlock()
				if _, err = restarted.StageStockRepositoryPool(ctx, 42, review.Revision, true); err == nil {
					t.Fatal("observe-only attach must not settle unknown pool intent")
				}
				switch mode {
				case "binding changed during ACK recovery", "lineage changed during ACK recovery":
					receipt := func() [3]string {
						t.Helper()
						var fields [3]string
						if e := j2.db.QueryRow("SELECT state,result_json,updated_at FROM intents WHERE request_id=?", stageKey).Scan(&fields[0], &fields[1], &fields[2]); e != nil {
							t.Fatal(e)
						}
						return fields
					}
					before := receipt()
					mu.Lock()
					onPoolRead = func() error {
						fake := strings.Repeat("e", 64)
						if mode == "binding changed during ACK recovery" {
							_, e := j2.db.Exec("UPDATE binding SET identity=? WHERE id=1", fake)
							return e
						}
						// An in-place journal replacement/corruption must not
						// let the stale Go handle settle the write. The normal
						// update trigger deliberately disallows this change.
						if _, e := j2.db.Exec("DROP TRIGGER journal_identity_immutable_update"); e != nil {
							return e
						}
						_, e := j2.db.Exec("UPDATE journal_identity SET lineage=? WHERE id=1", fake)
						return e
					}
					mu.Unlock()
					next, err := restarted.StageStockRepositoryPool(ctx, 42, review.Revision, false)
					if after := receipt(); after != before || after[0] != "unknown" {
						t.Fatal("recovery altered the receipt despite changed journal authority", next, err, after[0])
					}
					if !errors.Is(err, ErrJournal) || next != (StockRepositoryPoolProof{}) {
						t.Fatal("changed journal authority was not rejected", next, err)
					}
					if hold, e := restarted.Status(ctx); e != nil || !hold.WriteBlocked {
						t.Fatal("changed journal authority cleared the hold", hold, e)
					}
					recovered := 0
					if e := j2.db.QueryRow("SELECT count(*) FROM audit WHERE request_id=? AND kind='stock_repository_disabled_pool_ack_recovered'", stageKey).Scan(&recovered); e != nil || recovered != 0 {
						t.Fatal("changed journal authority recorded recovery audit", recovered, e)
					}
				case "validated pool ACK":
					mu.Lock()
					badPoolReadback = true
					mu.Unlock()
					if next, err := restarted.StageStockRepositoryPool(ctx, 42, review.Revision, false); !errors.Is(err, ErrStagedPoolObservation) || next != (StockRepositoryPoolProof{}) {
						t.Fatal("enabled exact pool is not sufficient evidence", next, err)
					}
					if hold, e := restarted.Status(ctx); e != nil || !hold.WriteBlocked {
						t.Fatal("mismatched pool cleared hold", hold, e)
					}
					mu.Lock()
					badPoolReadback = false
					changeOnPoolRead = true
					mu.Unlock()
					if next, err := restarted.StageStockRepositoryPool(ctx, 42, review.Revision, false); !errors.Is(err, garmapi.ErrManagementConflict) || next != (StockRepositoryPoolProof{}) {
						t.Fatal("GitHub identity changed across recovery readback", next, err)
					}
					if hold, e := restarted.Status(ctx); e != nil || !hold.WriteBlocked {
						t.Fatal("changed identity cleared hold", hold, e)
					}
					mu.Lock()
					changeOnPoolRead = false
					mu.Unlock()
					fr.renamed.Store(false)
					proof, err = restarted.StageStockRepositoryPool(ctx, 42, review.Revision, false)
					if err != nil || proof != (StockRepositoryPoolProof{RepositoryID: repoID, PoolID: poolID, GroupID: group, StageRequestID: stageKey}) {
						t.Fatal("did not recover exact durable ACK", proof, err)
					}
					if hold, e := restarted.Status(ctx); e != nil || hold.WriteBlocked {
						t.Fatal("verified recovery did not settle hold", hold, e)
					}
					recovered := 0
					if err = j2.db.QueryRow("SELECT count(*) FROM audit WHERE request_id=? AND kind='stock_repository_disabled_pool_ack_recovered'", stageKey).Scan(&recovered); err != nil || recovered != 1 {
						t.Fatal("missing recovery audit", recovered, err)
					}
				default:
					if next, err := restarted.StageStockRepositoryPool(ctx, 42, review.Revision, false); !errors.Is(err, ErrBlocked) || next != (StockRepositoryPoolProof{}) {
						t.Fatal("ambiguous ACK did not stay held", next, err)
					}
					if hold, e := restarted.Status(ctx); e != nil || !hold.WriteBlocked {
						t.Fatal("ambiguous ACK cleared write hold", hold, e)
					}
					mu.Lock()
					now := poolReads
					mu.Unlock()
					if now != gets {
						t.Fatal("queried a UUID without validated terminal ACK evidence", now, gets)
					}
				}
			case "identity changed during repository readback", "identity changed during pool readback":
				if e != nil || !fresh.Confirmed {
					t.Fatal(fresh, e)
				}
				mu.Lock()
				changeOnRepoRead = mode == "identity changed during repository readback"
				changeOnPoolRead = !changeOnRepoRead
				mu.Unlock()
				proof, err := m.StageStockRepositoryPool(ctx, 42, review.Revision, false)
				if !errors.Is(err, garmapi.ErrManagementConflict) || proof != (StockRepositoryPoolProof{}) {
					t.Fatalf("a changed GitHub identity returned a stage proof: %+v, %v", proof, err)
				}
				pending, err := m.Status(ctx)
				if err != nil || pending.WriteBlocked {
					t.Fatal("fresh observation failure changed the write journal", pending, err)
				}
				mu.Lock()
				got := poolPosts
				beforePoolPost := changeOnRepoRead
				changeOnRepoRead, changeOnPoolRead = false, false
				mu.Unlock()
				if (beforePoolPost && got != 0) || (!beforePoolPost && got != 1) {
					t.Fatal("unexpected stock pool writes", got)
				}
				// Restoring the original observation may resume staging. If the
				// disabled pool was already created, reuse its exact durable ACK.
				fr.renamed.Store(false)
				staged, err := m.StageStockRepositoryPool(ctx, 42, review.Revision, false)
				if err != nil || staged.PoolID != poolID {
					t.Fatal(staged, err)
				}
				// An attach must use a fresh observation, not that historical proof.
				mu.Lock()
				changeOnPoolRead = true
				mu.Unlock()
				if _, err = m.StageStockRepositoryPool(ctx, 42, review.Revision, true); !errors.Is(err, garmapi.ErrManagementConflict) {
					t.Fatal("observe-only stage trusted a changed GitHub identity", err)
				}
			case "confirmed row missing", "confirmed row unavailable", "confirmed UUID mismatch":
				if e != nil || !fresh.Confirmed || !fresh.StockBindingObserved {
					t.Fatal(fresh, e)
				}
				// Start a second manager from the same on-disk journal. A historical
				// ACK is not proof that the exact upstream row can be verified now.
				j2, err := OpenJournal(path, j.Lineage())
				if err != nil {
					t.Fatal(err)
				}
				defer j2.Close()
				restarted, err := New(wr, j2)
				if err != nil {
					t.Fatal(err)
				}
				snapshot := func() [4]string {
					t.Helper()
					var v [4]string
					if err := j2.db.QueryRow("SELECT state,result_json,updated_at,(SELECT count(*) FROM audit WHERE request_id=?) FROM intents WHERE request_id=?", fresh.RequestID, fresh.RequestID).Scan(&v[0], &v[1], &v[2], &v[3]); err != nil {
						t.Fatal(err)
					}
					return v
				}
				before := snapshot()
				if before[0] != "confirmed" || before[1] != string(encoded(fresh)) {
					t.Fatal("missing original confirmation")
				}
				mu.Lock()
				statusAfterConfirm = map[string]int{"confirmed row missing": 404, "confirmed row unavailable": 503, "confirmed UUID mismatch": 200}[mode]
				reads := repoReads
				mu.Unlock()
				received, err := restarted.ConfirmStockRepository(ctx, 42, review.Revision, true)
				if !errors.Is(err, ErrStockRegistrationUnverified) || received != (RepositoryEnrollment{}) {
					t.Fatalf("stale recovery result: %+v, %v", received, err)
				}
				if _, err = restarted.StageStockRepositoryPool(ctx, 42, review.Revision, false); err == nil {
					t.Fatal("staging allowed on a stale receipt")
				}
				mu.Lock()
				now := repoReads
				statusAfterConfirm = 0
				mu.Unlock()
				if now != reads+2 {
					t.Fatalf("wanted two exact UUID reads, got %d", now-reads)
				}
				// Failed evidence must neither remove nor rewrite the receipt. A
				// later read can verify the exact original UUID with no second POST.
				again, err := restarted.ConfirmStockRepository(ctx, 42, review.Revision, true)
				if err != nil || again != fresh {
					t.Fatal(again, err)
				}
				if after := snapshot(); after != before {
					t.Fatal("recovery modified the historical receipt or its audit trail")
				}
			case "known duplicate", "credential mismatch", "rename":
				if e == nil {
					t.Fatal("unqualified repository accepted")
				}
				if pending, x := m.Status(ctx); x != nil || pending.WriteBlocked {
					t.Fatal(pending, x)
				}
			case "lost ACK", "malformed ACK":
				if after, err := m.ReviewStockRepository(ctx, 42); err != nil || after.Readiness != stockReviewReconcile {
					t.Fatal("possible dispatch was incorrectly offered for retry", after, err)
				}
				if !errors.Is(e, ErrOutcomeUnknown) {
					t.Fatal(e)
				}
				if _, e = m.ConfirmStockRepository(ctx, 42, review.Revision, false); !errors.Is(e, ErrBlocked) {
					t.Fatal(e)
				}
				if _, e = m.ConfirmStockRepository(ctx, 42, review.Revision, true); !errors.Is(e, ErrBlocked) {
					t.Fatal("unacknowledged action guessed", e)
				}
			case "predispatch":
				if !errors.Is(e, garmapi.ErrManagementNotDispatched) {
					t.Fatal(e)
				}
				status, x := m.Status(ctx)
				if x != nil || status.WriteBlocked {
					t.Fatal(status, x)
				}
				checkReadiness := func(want string) {
					t.Helper()
					next, err := m.ReviewStockRepository(ctx, 42)
					if err != nil || next.Readiness != want || repoPosts != 0 || poolPosts != 0 {
						t.Fatalf("read-only review: want %s, got %+v, %v; POSTs %d/%d", want, next, err, repoPosts, poolPosts)
					}
				}
				checkReadiness(stockReviewSecretUnavailable)
				missingSecret = false
				fr.renamed.Store(true)
				checkReadiness(stockReviewReconcile) // Same numeric ID but different reviewed plan.
				fr.renamed.Store(false)
				const unrelated = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
				if _, e = j.begin(ctx, Intent{RequestID: unrelated, Kind: "pool", Target: unrelated, Reason: "unrelated", Before: encoded(struct{}{}), Desired: encoded(struct{}{})}, fingerprint, fingerprint); e != nil {
					t.Fatal("unrelated write slot blocked", e)
				}
				checkReadiness(stockReviewReconcile) // A different unresolved operation still holds the writer.
				if e = j.finish(ctx, unrelated, "rejected", nil); e != nil {
					t.Fatal(e)
				}
				if repoPosts != 0 {
					t.Fatal("possible POST on rejected dispatch")
				}
				// A rejected state alone is insufficient. Preserve then corrupt the
				// fixture's receipt, and prove both preflight and dispatch refuse it.
				var key string
				var original []byte
				if e := j.db.QueryRow("SELECT request_id,result_json FROM intents WHERE kind='repository'").Scan(&key, &original); e != nil {
					t.Fatal(e)
				}
				setReceipt := func(b []byte) {
					t.Helper()
					if _, err := j.db.Exec("UPDATE intents SET result_json=? WHERE request_id=?", b, key); err != nil {
						t.Fatal(err)
					}
				}
				setReceipt([]byte("{}"))
				checkReadiness(stockReviewReconcile)
				if _, err := m.ConfirmStockRepository(ctx, 42, review.Revision, false); !errors.Is(err, ErrRequestConflict) {
					t.Fatal("corrupt no-dispatch receipt reopened", err)
				}
				setReceipt(original)
				checkReadiness(stockReviewReady)
				retry, e := m.ConfirmStockRepository(ctx, 42, review.Revision, false)
				if e != nil || !retry.StockBindingObserved {
					t.Fatal(retry, e)
				}
			case "readback failed":
				if !errors.Is(e, ErrOutcomeUnknown) {
					t.Fatal(e)
				}
				mu.Lock()
				canRead = true
				mu.Unlock()
				fresh, e = m.ConfirmStockRepository(ctx, 42, review.Revision, true)
				if e != nil || fresh.RepositoryID != repoID || !fresh.Confirmed || !fresh.StockBindingObserved {
					t.Fatal(fresh, e)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			wantRepo, wantPool := 1, 0
			if mode == "known duplicate" || mode == "credential mismatch" || mode == "rename" {
				wantRepo = 0
			}
			if mode == "ok" || mode == "identity changed during repository readback" || mode == "identity changed during pool readback" || mode == "validated pool ACK" || mode == "lost pool ACK" || mode == "malformed pool ACK" || mode == "legacy pool ACK" || mode == "pending pool ACK" || mode == "binding changed during ACK recovery" || mode == "lineage changed during ACK recovery" {
				wantPool = 1
			}
			if repoPosts != wantRepo || poolPosts != wantPool {
				t.Fatal(repoPosts, poolPosts)
			}
		})
	}
}

func TestExistingPoolChoiceKeepsLegacyStagedBudgetProofBytes(t *testing.T) {
	legacy := []byte(`{"RepositoryID":"repo","PoolID":"pool","GroupID":"group","StageRequestID":"stage"}`)
	p := StockRepositoryPoolProof{RepositoryID: "repo", PoolID: "pool", GroupID: "group", StageRequestID: "stage"}
	got, e := json.Marshal(p)
	if e != nil || string(got) != string(legacy) {
		t.Fatal(string(got), e)
	}
	var decoded StockRepositoryPoolProof
	if e = json.Unmarshal(legacy, &decoded); e != nil || decoded != p {
		t.Fatal(decoded, e)
	}
	p.Existing = true
	got, e = json.Marshal(p)
	if e != nil || string(got) != `{"RepositoryID":"repo","PoolID":"pool","GroupID":"group","StageRequestID":"stage","Existing":true}` {
		t.Fatal(string(got), e)
	}
}
