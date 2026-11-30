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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolveCIWorkflowEvidence(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	sign := func(t *testing.T, claims map[string]any) string {
		t.Helper()
		raw, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		p := enc([]byte(`{"alg":"RS256","typ":"JWT","kid":"fixture"}`)) + "." + enc(raw)
		sum := sha256.Sum256([]byte(p))
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return p + "." + enc(sig)
	}
	const callerRoot = "/repos/owner/repo"
	const checkID = ciFirstJobID + 12
	caller := CIRepository{Repository: Repository{GarmID: "caller", Host: "github.com", Owner: "owner", Name: "repo"}, GitHubID: ciRepoID}
	reusable := CIRepository{Repository: Repository{GarmID: "reusable", Host: "github.com", Owner: "lib", Name: "actions"}, GitHubID: 404}
	callerCommit := strings.Repeat("1", 40)
	callerBody := "name: caller\r\njobs: {}\r\n"
	reuseBody := "name: reuse\njobs: {}\n"
	for _, fault := range []string{"direct", "reusable", "wrong run", "wrong check ID", "unstable reference", "wrong pin", "missing caller pin", "missing reusable pin", "other source", "different repo", "other API origin", "same credentials", "bad reusable bytes", "expired during reads", "lease expires", "keys expire", "canceled during reads", "clock regresses"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var actions, contents, references atomic.Int32
			var jumped atomic.Bool
			refs := ""
			if fault != "direct" {
				refs = "[" + defRef("main", defSHA, "refs/heads/main") + "]"
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				send := func(v any) { _ = json.NewEncoder(w).Encode(v) }
				actual := r.Header.Get("Authorization")
				if r.Method != http.MethodGet || r.Header.Get("X-GitHub-Api-Version") != "2026-03-10" {
					t.Error("unexpected request")
					w.WriteHeader(400)
					return
				}
				if actual == "Bearer fixture-actions" {
					actions.Add(1)
					switch r.URL.Path {
					case ciFixtureAttempt:
						count := references.Add(1)
						if fault == "unstable reference" && count == 3 {
							io.WriteString(w, defRun("[]"))
							return
						}
						io.WriteString(w, defRun(refs))
					case ciFixtureAttempt + "/jobs":
						send(map[string]any{"total_count": 1, "jobs": []json.RawMessage{json.RawMessage(defJob(ciFirstJobID, ciDefinitionGitHubAPI+callerRoot+"/check-runs/"+strconv.FormatInt(checkID, 10)))}})
					default:
						t.Errorf("unexpected Actions route %s", r.URL.Path)
						w.WriteHeader(404)
					}
					return
				}
				if actual != "Bearer fixture-contents" {
					t.Error("unexpected credential")
					w.WriteHeader(403)
					return
				}
				if r.URL.RawQuery != "" {
					t.Error("unexpected Contents query")
					w.WriteHeader(400)
					return
				}
				contents.Add(1)
				rp, body, file, commit := caller, callerBody, "ci.yml", callerCommit
				root := callerRoot
				if strings.HasPrefix(r.URL.Path, "/repos/lib/actions") {
					rp, body, file, commit = reusable, reuseBody, "base.yml", defSHA
					root = "/repos/lib/actions"
				}
				tree, gh, wf := strings.Repeat("2", 40), strings.Repeat("3", 40), strings.Repeat("4", 40)
				blob := fmt.Sprintf("%x", sha1.Sum([]byte(fmt.Sprintf("blob %d%c%s", len(body), 0, body))))
				switch strings.TrimPrefix(r.URL.Path, root) {
				case "":
					send(map[string]any{"id": rp.GitHubID, "full_name": rp.Owner + "/" + rp.Name})
				case "/git/commits/" + commit:
					send(map[string]any{"sha": commit, "tree": map[string]string{"sha": tree}})
				case "/git/trees/" + tree, "/git/trees/" + gh, "/git/trees/" + wf:
					obj := strings.TrimPrefix(r.URL.Path, root+"/git/trees/")
					p, mode, typ, child := ".github", "040000", "tree", gh
					if obj == gh {
						p, child = "workflows", wf
					} else if obj == wf {
						p, mode, typ, child = file, "100644", "blob", blob
					}
					send(map[string]any{"sha": obj, "truncated": false, "tree": []map[string]string{{"path": p, "mode": mode, "type": typ, "sha": child}}})
				case "/git/blobs/" + blob:
					if rp == reusable {
						switch fault {
						case "expired during reads", "lease expires", "keys expire", "clock regresses":
							jumped.Store(true)
						case "canceled during reads":
							cancel()
						case "bad reusable bytes":
							body = strings.ReplaceAll(body, "reuse", "wrong")
						}
					}
					send(map[string]any{"sha": blob, "encoding": "base64", "size": len(body), "content": base64.StdEncoding.EncodeToString([]byte(body))})
				default:
					t.Errorf("unexpected Contents route %s", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			trust := &tls.Config{RootCAs: roots}
			creds := func(_ context.Context, ref string) (string, error) { return "fixture-" + ref, nil }
			// The test-only transport redirects actual TLS traffic to the authenticated
			// local fixture while exercising the production API origin validation.
			transport := func(c *GitHubClient) {
				c.http.Transport = ciOIDCTestClient(func(r *http.Request) (*http.Response, error) {
					if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" {
						return nil, ErrObservation
					}
					request := r.Clone(r.Context())
					request.URL.Host = strings.TrimPrefix(srv.URL, "https://")
					return srv.Client().Transport.RoundTrip(request)
				})
			}
			c, err := NewCIHealthGitHub(ciDefinitionGitHubAPI, "github.com", "actions", creds, trust, []Repository{caller.Repository})
			if err != nil {
				t.Fatal(err)
			}
			transport(c)
			defer c.Close()
			source, err := NewCIHealthSource(c, []CIRepository{caller})
			if err != nil {
				t.Fatal(err)
			}
			a, err := source.ReadCIAttempt(ctx, caller.GarmID, ciRunID, 2)
			if err != nil {
				t.Fatal(err)
			}
			pins := []ciWorkflowFilePin{{caller, ".github/workflows/ci.yml", callerCommit}, {reusable, ".github/workflows/base.yml", defSHA}}
			switch fault {
			case "wrong pin":
				pins[0].Repository.GitHubID--
			case "missing caller pin":
				pins = pins[1:]
			case "missing reusable pin":
				pins = pins[:1]
			}
			endpt, ref := ciDefinitionGitHubAPI, "contents"
			if fault == "other API origin" {
				endpt = "https://other.invalid"
			}
			if fault == "same credentials" {
				ref = "actions"
			}
			files, err := newCIWorkflowFileReader(endpt, "github.com", ref, creds, trust, pins)
			if err != nil {
				t.Fatal(err)
			}
			defer files.Close()
			transport(files.client)
			if fault == "other source" {
				source, err = NewCIHealthSource(c, []CIRepository{caller})
				if err != nil {
					t.Fatal(err)
				}
			}
			enroll := ciOIDCEnrollment{Repo: caller, OwnerID: 39, Audience: "garm:workflow-metadata", Subject: "repo:owner/repo:ref:refs/heads/main"}
			if fault == "different repo" {
				enroll.Repo.GitHubID--
			}
			now := time.Now()
			exp := now.Add(time.Minute).Unix()
			if fault == "expired during reads" {
				exp = now.Add(10 * time.Second).Unix()
			}
			if fault == "lease expires" {
				exp = now.Add(3 * time.Minute).Unix()
			}
			claims := map[string]any{"iss": ciOIDCIssuer, "aud": enroll.Audience, "sub": enroll.Subject, "jti": "fixture-replay-key", "iat": now.Unix() - 1, "nbf": now.Unix() - 10, "exp": exp,
				"repository_id": strconv.FormatInt(caller.GitHubID, 10), "repository_owner_id": "39", "repository": "owner/repo", "run_id": strconv.FormatInt(ciRunID, 10),
				"run_attempt": "2", "check_run_id": checkID, "workflow_ref": "owner/repo/.github/workflows/ci.yml@refs/heads/main", "workflow_sha": callerCommit}
			if fault != "direct" {
				claims["job_workflow_ref"] = "lib/actions/.github/workflows/base.yml@refs/heads/main"
				claims["job_workflow_sha"] = defSHA
			}
			if fault == "wrong run" {
				claims["run_id"] = "42"
			}
			if fault == "wrong check ID" {
				claims["check_run_id"] = checkID + 1
			}
			keys := &ciOIDCKeys{fetched: now, keys: map[string]*rsa.PublicKey{"fixture": &priv.PublicKey}}
			if fault == "keys expire" {
				keys.fetched = now.Add(-4*time.Minute - 45*time.Second)
			}
			clock := func() ciArtifactTick {
				n := time.Now()
				if jumped.Load() {
					if fault == "clock regresses" {
						n = n.Add(-time.Second)
					}
					if fault == "expired during reads" {
						n = n.Add(12 * time.Second)
					}
					if fault == "lease expires" {
						n = n.Add(ciAttemptLifetime)
					}
					if fault == "keys expire" {
						n = n.Add(20 * time.Second)
					}
				}
				return ciArtifactTick{wall: n.UTC(), monotonic: n}
			}
			got, err := ciResolveWorkflowEvidenceAt(ctx, source, files, keys, enroll, a, sign(t, claims), clock)
			if fault == "direct" || fault == "reusable" {
				if err != nil || got.sourceID != source.id || got.workflowID != 10 || got.jobID != ciFirstJobID || got.checkRunID != checkID || got.repositoryID != caller.GitHubID || got.ownerID != 39 ||
					got.caller.locator.commit != callerCommit || got.caller.sha256 != sha256.Sum256([]byte(callerBody)) || got.caller.size != len(callerBody) || got.verified.replayKey == [32]byte{} ||
					got.observedAt.IsZero() || !got.observedAt.Before(got.validUntil) || !got.verified.expires.Equal(time.Unix(exp, 0)) || got.validUntil.After(got.verified.expires) {
					t.Fatalf("valid fixture rejected: %+v, %v", got, err)
				}
				if got.hasReusable != (fault == "reusable") {
					t.Fatal("incorrect reusable state")
				}
				if got.hasReusable {
					if got.reusable.repositoryID != reusable.GitHubID || got.reusable.locator.commit != defSHA || got.reusable.sha256 != sha256.Sum256([]byte(reuseBody)) || contents.Load() != 14 {
						t.Fatalf("unbound reusable evidence %+v", got.reusable)
					}
				} else if contents.Load() != 7 {
					t.Fatal("direct resolution fetched extra files")
				}
			} else {
				if err == nil || got != (ciResolvedWorkflowEvidence{}) {
					t.Fatal("adverse fixture returned evidence")
				}
				switch fault {
				case "wrong pin", "missing caller pin", "missing reusable pin", "wrong check ID", "unstable reference":
					if contents.Load() != 0 {
						t.Fatal("missing proof reached Contents")
					}
				case "wrong run", "other source", "different repo", "other API origin", "same credentials":
					if actions.Load() != 1 || contents.Load() != 0 {
						t.Fatal("wrong enrollment or attempt reached GitHub")
					}
				case "expired during reads", "lease expires", "keys expire", "canceled during reads", "clock regresses":
					if contents.Load() < 13 {
						t.Fatal("fixture never reached the final phase")
					}
				}
			}
		})
	}
}
