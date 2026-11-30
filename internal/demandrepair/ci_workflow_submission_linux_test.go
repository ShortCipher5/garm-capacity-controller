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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCIWorkflowSubmissionHTTP(t *testing.T) {
	ctx := t.Context()
	// With no runtime opt-in even a well-framed HTTPS request hits no route.
	disabled, err := newCIWorkflowSubmissionHandler(false, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://fixture.invalid"+ciWorkflowSubmissionPath, nil)
	disabledResult := httptest.NewRecorder()
	disabled.ServeHTTP(disabledResult, req)
	if disabledResult.Code != http.StatusNotFound {
		t.Fatal("default accidentally exposes route")
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	keys := &ciOIDCKeys{fetched: now, keys: map[string]*rsa.PublicKey{"fixture": &priv.PublicKey}}
	caller := CIRepository{Repository: Repository{GarmID: "caller", Host: "github.com", Owner: "owner", Name: "repo"}, GitHubID: ciRepoID}
	enroll := ciOIDCEnrollment{Repo: caller, OwnerID: 39, Audience: "garm:submission-test", Subject: "repo:owner/repo:ref:refs/heads/main"}
	const checkID = 9007199254741003
	workflowCommit := strings.Repeat("1", 40)
	workflowBody := "name: evidence\njobs: {}\n"
	const repoRoot = "/repos/owner/repo"
	signer := func(jti, sha string) string {
		t.Helper()
		claims := map[string]any{"iss": ciOIDCIssuer, "aud": enroll.Audience, "sub": enroll.Subject, "jti": jti, "iat": now.Unix() - 1, "nbf": now.Unix() - 60, "exp": now.Unix() + 120,
			"repository_id": fmt.Sprint(caller.GitHubID), "repository_owner_id": "39", "repository": "owner/repo", "run_id": fmt.Sprint(ciRunID),
			"run_attempt": "2", "check_run_id": fmt.Sprint(checkID), "workflow_ref": "owner/repo/.github/workflows/ci.yml@refs/heads/main", "workflow_sha": sha}
		raw, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		enc := base64.RawURLEncoding.EncodeToString
		p := enc([]byte(`{"alg":"RS256","typ":"JWT","kid":"fixture"}`)) + "." + enc(raw)
		sum := sha256.Sum256([]byte(p))
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return p + "." + enc(sig)
	}
	token := signer("stable-test-replay", workflowCommit)
	gate := new(ciMetadataEnrollment)
	var actions, contents atomic.Int32
	var revoke atomic.Bool
	root, gh, wf := strings.Repeat("2", 40), strings.Repeat("3", 40), strings.Repeat("4", 40)
	blob := fmt.Sprintf("%x", sha1.Sum([]byte(fmt.Sprintf("blob %d%c%s", len(workflowBody), 0, workflowBody))))
	ghSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		push := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		if r.Method != http.MethodGet || r.Header.Get("X-GitHub-Api-Version") != "2026-03-10" {
			t.Error("unapproved REST request")
			w.WriteHeader(400)
			return
		}
		switch r.Header.Get("Authorization") {
		case "Bearer fixture-actions":
			actions.Add(1)
			switch r.URL.Path {
			case ciFixtureAttempt:
				io.WriteString(w, defRun("[]"))
			case ciFixtureAttempt + "/jobs":
				push(map[string]any{"total_count": 1, "jobs": []json.RawMessage{json.RawMessage(defJob(ciFirstJobID, fmt.Sprintf("%s%s/check-runs/%d", ciDefinitionGitHubAPI, repoRoot, checkID)))}})
			default:
				t.Error("unexpected Actions route")
				w.WriteHeader(404)
			}
		case "Bearer fixture-contents":
			contents.Add(1)
			switch r.URL.Path {
			case repoRoot:
				push(map[string]any{"id": caller.GitHubID, "full_name": "owner/repo"})
			case repoRoot + "/git/commits/" + workflowCommit:
				push(map[string]any{"sha": workflowCommit, "tree": map[string]string{"sha": root}})
			case repoRoot + "/git/trees/" + root, repoRoot + "/git/trees/" + gh, repoRoot + "/git/trees/" + wf:
				obj := strings.TrimPrefix(r.URL.Path, repoRoot+"/git/trees/")
				p, mode, typ, child := ".github", "040000", "tree", gh
				if obj == gh {
					p, child = "workflows", wf
				} else if obj == wf {
					p, mode, typ, child = "ci.yml", "100644", "blob", blob
				}
				push(map[string]any{"sha": obj, "truncated": false, "tree": []map[string]string{{"path": p, "mode": mode, "type": typ, "sha": child}}})
			case repoRoot + "/git/blobs/" + blob:
				if revoke.Load() {
					gate.revoke()
				}
				push(map[string]any{"sha": blob, "encoding": "base64", "size": len(workflowBody), "content": base64.StdEncoding.EncodeToString([]byte(workflowBody))})
			default:
				t.Error("unexpected Contents route")
				w.WriteHeader(404)
			}
		default:
			t.Error("OAuth assertion or unknown credential crossed the submission boundary")
			w.WriteHeader(403)
		}
	}))
	defer ghSrv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ghSrv.Certificate())
	trust := &tls.Config{RootCAs: roots}
	creds := func(_ context.Context, ref string) (string, error) { return "fixture-" + ref, nil }
	// Authenticate actual local TLS and check that production constructs only
	// the fixed api.github.com origin. No network call leaves the fixture.
	wire := func(c *GitHubClient) {
		c.http.Transport = ciOIDCTestClient(func(r *http.Request) (*http.Response, error) {
			if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" {
				return nil, ErrObservation
			}
			request := r.Clone(r.Context())
			request.URL.Host = strings.TrimPrefix(ghSrv.URL, "https://")
			return ghSrv.Client().Transport.RoundTrip(request)
		})
	}
	c, err := NewCIHealthGitHub(ciDefinitionGitHubAPI, "github.com", "actions", creds, trust, []Repository{caller.Repository})
	if err != nil {
		t.Fatal(err)
	}
	wire(c)
	defer c.Close()
	s, err := NewCIHealthSource(c, []CIRepository{caller})
	if err != nil {
		t.Fatal(err)
	}
	pins := []ciWorkflowFilePin{{caller, ".github/workflows/ci.yml", workflowCommit}}
	files, err := newCIWorkflowFileReader(ciDefinitionGitHubAPI, "github.com", "contents", creds, trust, pins)
	if err != nil {
		t.Fatal(err)
	}
	wire(files.client)
	defer files.Close()
	st, err := initializeCIMetadataReceiptStore(ctx, ciReceiptTestPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.close()
	var snapshots atomic.Pointer[ciOIDCKeys]
	snapshots.Store(keys)
	h, err := newCIWorkflowSubmissionHandler(true, s, files, &snapshots, gate, st)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(h)
	defer server.Close()
	replace := func(id int64) {
		t.Helper()
		if err := gate.replace(ciMetadataEnrollmentConfig{SourceID: s.id, WorkflowID: id, OIDC: enroll, Files: pins}); err != nil {
			t.Fatal(err)
		}
	}
	count := func(want int) {
		t.Helper()
		for _, table := range []string{"jobs", "metadata", "replays"} {
			var got int
			if err := st.db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&got); err != nil || got != want {
				t.Fatalf("wrong %s count: %d, %v", table, got, err)
			}
		}
	}
	check := func(method, path string, body io.Reader, headers map[string][]string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, server.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range headers {
			req.Header[k] = v
		}
		r, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		bytes, err := io.ReadAll(r.Body)
		if err != nil || r.StatusCode != want || len(bytes) != 0 || r.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected response: %d bytes=%d error=%v", r.StatusCode, len(bytes), err)
		}
	}
	auth := map[string][]string{"Authorization": {"Bearer " + token}}
	bare := ciWorkflowSubmissionPath
	check(http.MethodPost, bare, nil, auth, http.StatusNotFound)
	replace(10)
	check(http.MethodGet, bare, nil, auth, http.StatusMethodNotAllowed)
	check(http.MethodPost, "/repos/caller", nil, auth, http.StatusNotFound)
	check(http.MethodPost, bare+"?repository=https%3A%2F%2Fexample.invalid", nil, auth, http.StatusBadRequest)
	check(http.MethodPost, bare, strings.NewReader(`{"run_id":18,"repo":"remote","authorization":"other"}`), auth, http.StatusBadRequest)
	check(http.MethodPost, bare, io.LimitReader(strings.NewReader(""), 1), auth, http.StatusBadRequest)
	check(http.MethodPost, bare, nil, map[string][]string{"Authorization": {"Bearer " + token, "Bearer " + token}}, http.StatusUnauthorized)
	check(http.MethodPost, bare, nil, nil, http.StatusUnauthorized)
	check(http.MethodPost, bare, nil, map[string][]string{"Authorization": {"Bearer invalid"}}, http.StatusUnauthorized)
	check(http.MethodPost, bare, nil, map[string][]string{"Authorization": {"Bearer " + signer("different", strings.Repeat("5", 40))}}, http.StatusUnauthorized)
	check(http.MethodPost, bare, nil, map[string][]string{"Authorization": {"Bearer " + token}, "Proxy-Authorization": {"Bearer extra"}}, http.StatusBadRequest)
	check(http.MethodPost, bare, nil, map[string][]string{"Authorization": {"Bearer " + token}, "Origin": {"https://example.invalid"}}, http.StatusBadRequest)
	snapshots.Store(nil)
	check(http.MethodPost, bare, nil, auth, http.StatusUnauthorized)
	snapshots.Store(keys)
	if actions.Load() != 0 || contents.Load() != 0 {
		t.Fatal("invalid, disabled or unenrolled submissions reached upstream")
	}
	count(0)
	h.busy.Lock()
	check(http.MethodPost, bare, nil, auth, http.StatusTooManyRequests)
	h.busy.Unlock()
	replace(11)
	check(http.MethodPost, bare, nil, auth, http.StatusServiceUnavailable)
	if actions.Load() != 1 || contents.Load() != 0 {
		t.Fatal("wrong workflow went past attempt minting")
	}
	count(0)
	replace(10)
	revoke.Store(true)
	check(http.MethodPost, bare, nil, auth, http.StatusServiceUnavailable)
	count(0)
	revoke.Store(false)
	replace(10)
	check(http.MethodPost, bare, nil, auth, http.StatusNoContent)
	count(1)
	check(http.MethodPost, bare, nil, auth, http.StatusNoContent)
	count(1)
	check(http.MethodPost, bare, nil, map[string][]string{"Authorization": {"Bearer " + signer("different-identifier", workflowCommit)}}, http.StatusServiceUnavailable)
	count(1)
	var persisted string
	if err := st.db.QueryRowContext(ctx, "SELECT payload FROM metadata").Scan(&persisted); err != nil || strings.Contains(persisted, token) || strings.Contains(persisted, "stable-test-replay") || strings.Contains(persisted, workflowBody) {
		t.Fatal("raw token, identifier or file bytes in metadata")
	}
	gate.revoke()
	prev := actions.Load()
	check(http.MethodPost, bare, nil, auth, http.StatusNotFound)
	if actions.Load() != prev {
		t.Fatal("revoked enrollment read upstream")
	}
}
