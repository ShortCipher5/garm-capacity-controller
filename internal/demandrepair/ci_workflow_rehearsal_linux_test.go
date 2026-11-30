package demandrepair

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// One offline rehearsal for the seams not covered by separate component
// fixtures: private runtime -> authenticated submission -> durable receipt ->
// genuinely observed exact-job proof -> independently authorized local view.
// The only HTTP listeners in this test are ephemeral loopback fixtures.
func TestCIWorkflowEvidenceOfflineRehearsal(t *testing.T) {
	ctx := t.Context()
	tlsOwner, relay, _, relayPin := ciWorkflowTestTLS(t)
	config := ciWorkflowTestRuntimeConfig(tlsOwner, relayPin, ciReceiptTestPath(t), "")
	st, err := initializeCIMetadataReceiptStore(ctx, config.ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	config.ledgerLineage = st.lineage
	if err := st.close(); err != nil {
		t.Fatal(err)
	}
	const checkID = 9007199254741003
	const callerRoot = "/repos/owner/repo"
	const calledRoot = "/repos/lib/actions"
	const versions = "2026-03-10"
	caller := config.oidc.Repo
	called := CIRepository{Repository: Repository{GarmID: "fixture-library", Host: "github.com", Owner: "lib", Name: "actions"}, GitHubID: 77}
	const workflowID = 10
	const selectedAttempt = 2
	config.pins = append(config.pins, ciWorkflowFilePin{called, ".github/workflows/base.yml", strings.Repeat("6", 40)})
	config.resolveActions = func(_ context.Context, ref string) (string, error) {
		if ref != config.actionRef {
			return "", ErrObservation
		}
		return "fixture-actions-read", nil
	}
	config.resolveContents = func(_ context.Context, ref string) (string, error) {
		if ref != config.contentsRef {
			return "", ErrObservation
		}
		return "fixture-contents-read", nil
	}

	type workflow struct {
		repo               CIRepository
		name, commit, body string
	}
	fixtureFiles := map[string]workflow{
		callerRoot: {caller, "ci.yml", config.pins[0].Commit, "name: top\r\non: workflow_dispatch\r\njobs: {}\r\n"},
		calledRoot: {called, "base.yml", config.pins[1].Commit, "name: selected\non: workflow_call\njobs: {}\n"},
	}
	var actionReads, contentReads atomic.Int32
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		send := func(x any) { _ = json.NewEncoder(w).Encode(x) }
		if r.Method != http.MethodGet || r.Header.Get("X-GitHub-Api-Version") != versions {
			t.Error("unapproved upstream request")
			w.WriteHeader(400)
			return
		}
		switch r.Header.Get("Authorization") {
		case "Bearer fixture-actions-read":
			actionReads.Add(1)
			switch r.URL.Path {
			case ciFixtureAttempt:
				io.WriteString(w, defRun("["+defRef("main", config.pins[1].Commit, "refs/heads/main")+"]"))
			case ciFixtureAttempt + "/jobs":
				url := fmt.Sprintf("%s%s/check-runs/%d", ciDefinitionGitHubAPI, callerRoot, checkID)
				send(map[string]any{"total_count": 1, "jobs": []json.RawMessage{json.RawMessage(defJob(ciFirstJobID, url))}})
			default:
				t.Error("unexpected Actions read")
				w.WriteHeader(404)
			}
		case "Bearer fixture-contents-read":
			contentReads.Add(1)
			var root string
			var f workflow
			for p, v := range fixtureFiles {
				if r.URL.Path == p || strings.HasPrefix(r.URL.Path, p+"/") {
					root, f = p, v
					break
				}
			}
			top, gh, workflows := strings.Repeat("2", 40), strings.Repeat("3", 40), strings.Repeat("4", 40)
			blob := fmt.Sprintf("%x", sha1.Sum([]byte(fmt.Sprintf("blob %d%c%s", len(f.body), 0, f.body))))
			switch sub := strings.TrimPrefix(r.URL.Path, root); sub {
			case "":
				send(map[string]any{"id": f.repo.GitHubID, "full_name": f.repo.Owner + "/" + f.repo.Name})
			case "/git/commits/" + f.commit:
				send(map[string]any{"sha": f.commit, "tree": map[string]string{"sha": top}})
			case "/git/trees/" + top, "/git/trees/" + gh, "/git/trees/" + workflows:
				sha := strings.TrimPrefix(sub, "/git/trees/")
				path, mode, kind, target := ".github", "040000", "tree", gh
				if sha == gh {
					path, target = "workflows", workflows
				} else if sha == workflows {
					path, mode, kind, target = f.name, "100644", "blob", blob
				}
				send(map[string]any{"sha": sha, "truncated": false, "tree": []map[string]string{{"path": path, "mode": mode, "type": kind, "sha": target}}})
			case "/git/blobs/" + blob:
				send(map[string]any{"sha": blob, "size": len(f.body), "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(f.body))})
			default:
				t.Error("unexpected Contents read")
				w.WriteHeader(404)
			}
		default:
			t.Error("incoming bearer crossed the credential boundary")
			w.WriteHeader(403)
		}
	}))
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	config.githubTrust = &tls.Config{RootCAs: roots}
	signingKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	snapshot := &ciOIDCKeys{keys: map[string]*rsa.PublicKey{"offline-fixture": &signingKey.PublicKey}, fetched: now}
	rt, err := buildCIWorkflowRuntime(ctx, config, func(context.Context) (*ciOIDCKeys, error) { return snapshot, nil }, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close(ctx)
	bounce := func(c *GitHubClient) {
		c.http.Transport = ciOIDCTestClient(func(r *http.Request) (*http.Response, error) {
			if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" {
				return nil, ErrObservation
			}
			request := r.Clone(r.Context())
			request.URL.Host = strings.TrimPrefix(fixture.URL, "https://")
			return fixture.Client().Transport.RoundTrip(request)
		})
	}
	bounce(rt.actions)
	bounce(rt.files.client)
	// The owner pins its precise observer instance for the read side. The
	// handler on the write side mints its own independent observations.
	observer, err := NewCIHealthSource(rt.actions, []CIRepository{caller})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := newCIWorkflowDefinitionReader(observer, rt.enrollment, rt.store)
	if err != nil {
		t.Fatal(err)
	}
	a, err := observer.ReadCIAttempt(ctx, caller.GarmID, ciRunID, selectedAttempt)
	if err != nil {
		t.Fatal(err)
	}
	d, err := observer.ReadCIAttemptDefinitionInputs(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	job := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: observer.SourceID(), RepositoryID: caller.GitHubID, WorkflowID: workflowID, RunID: ciRunID, Attempt: selectedAttempt}, JobID: ciFirstJobID}
	if _, err := reader.lookupVerifiedDefinition(ctx, d, job); err != ErrObservation {
		t.Fatal("unsubmitted job already visible")
	}

	claims := map[string]any{
		"iss": ciOIDCIssuer, "aud": config.oidc.Audience, "sub": config.oidc.Subject, "jti": "disposable-rehearsal",
		"iat": now.Unix() - 1, "nbf": now.Unix() - 30, "exp": now.Unix() + 120, "repository": "owner/repo", "repository_id": fmt.Sprint(caller.GitHubID),
		"repository_owner_id": fmt.Sprint(config.oidc.OwnerID), "run_id": fmt.Sprint(ciRunID), "run_attempt": "2", "check_run_id": fmt.Sprint(checkID),
		"workflow_ref": "owner/repo/.github/workflows/ci.yml@refs/heads/main", "workflow_sha": config.pins[0].Commit,
		"job_workflow_ref": "lib/actions/.github/workflows/base.yml@refs/heads/main", "job_workflow_sha": config.pins[1].Commit,
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	input := enc([]byte(`{"typ":"JWT","alg":"RS256","kid":"offline-fixture"}`)) + "." + enc(raw)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, signingKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	token := input + "." + enc(sig)
	private := httptest.NewUnstartedServer(rt.server.Handler)
	private.Config, private.TLS = rt.server, rt.server.TLSConfig
	private.StartTLS()
	defer private.Close()
	tr := &http.Transport{TLSClientConfig: relay}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	submit := func(want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, private.URL+ciWorkflowSubmissionPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || len(data) != 0 || resp.StatusCode != want || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("wrong submission result %d", resp.StatusCode)
		}
	}
	submit(http.StatusNoContent)
	submit(http.StatusNoContent)
	for _, table := range []string{"jobs", "metadata", "replays"} {
		var count int
		if err := rt.store.db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 1 {
			t.Fatalf("repeat changed %s count", table)
		}
	}
	actionsBefore, contentsBefore := actionReads.Load(), contentReads.Load()
	if actionsBefore == 0 || contentsBefore != 28 {
		t.Fatal("the full byte reader was not exercised for both submissions")
	}
	view, err := reader.lookupVerifiedDefinition(ctx, d, job)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := view.current(ctx)
	callerSum, calledSum := sha256.Sum256([]byte(fixtureFiles[callerRoot].body)), sha256.Sum256([]byte(fixtureFiles[calledRoot].body))
	if !ok || got.Job != job || got.CallerSHA256 != hex.EncodeToString(callerSum[:]) || got.ReusableSHA256 != hex.EncodeToString(calledSum[:]) {
		t.Fatal("scoped read did not return both independently pinned file fingerprints")
	}
	rt.enrollment.revoke()
	if _, ok := view.current(ctx); ok {
		t.Fatal("outstanding view survived revocation")
	}
	if _, err := reader.lookupVerifiedDefinition(ctx, d, job); err != ErrObservation {
		t.Fatal("revoked scope minted a new view")
	}
	submit(http.StatusNotFound)
	if actionReads.Load() != actionsBefore || contentReads.Load() != contentsBefore {
		t.Fatal("receipt read or revoked request contacted upstream")
	}
	if err := rt.close(ctx); err != nil {
		t.Fatal(err)
	}
	// Revocation withdraws access without rewriting/erasing the private audit row.
	audit, err := openCIMetadataReceiptStore(ctx, config.ledgerPath, config.ledgerLineage)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.close()
	receipt, err := audit.lookup(ctx, time.Now().UTC(), job)
	if err != nil || receipt.Caller.Digest != callerSum || receipt.Reusable == nil || receipt.Reusable.Digest != calledSum {
		t.Fatal("private audit row changed during shutdown", err)
	}
}
