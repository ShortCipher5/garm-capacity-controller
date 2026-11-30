package demandrepair

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Hosted-only diagnostic. Never enable this under the normal repository CI.
// See docs/workflow-oidc-qualification.md for the disposable operator setup.
func TestCIWorkflowOIDCDisposableHosted(t *testing.T) {
	if os.Getenv("GARM_OIDC_QUALIFY_DISPOSABLE") != "operator-confirmed-v1" {
		t.Skip("disposable hosted qualification is disabled")
	}
	env := os.Getenv
	repoName := env("GARM_OIDC_QUALIFY_REPOSITORY")
	owner, name, ok := strings.Cut(repoName, "/")
	if !ok || !segment.MatchString(owner) || !segment.MatchString(name) || !strings.HasPrefix(name, "garm-oidc-qual-") ||
		env("GITHUB_REPOSITORY") != repoName || env("GITHUB_ACTIONS") != "true" || env("RUNNER_ENVIRONMENT") != "github-hosted" ||
		env("GITHUB_EVENT_NAME") != "workflow_dispatch" || env("GITHUB_SERVER_URL") != "https://github.com" || env("GITHUB_API_URL") != ciDefinitionGitHubAPI {
		t.Fatal("not an approved disposable manually dispatched GitHub.com runner job")
	}
	pos := func(s string) int64 {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 1 || strconv.FormatInt(n, 10) != s {
			t.Fatal("missing/invalid approved numeric metadata")
		}
		return n
	}
	repoID := pos(env("GARM_OIDC_QUALIFY_REPO_ID"))
	if pos(env("GITHUB_REPOSITORY_ID")) != repoID {
		t.Fatal("immutable repository enrollment disagrees")
	}
	repo := CIRepository{Repository: Repository{GarmID: "disposable-qualification", Host: "github.com", Owner: owner, Name: name}, GitHubID: repoID}
	enroll := ciOIDCEnrollment{Repo: repo, OwnerID: pos(env("GARM_OIDC_QUALIFY_OWNER_ID")), Audience: env("GARM_OIDC_QUALIFY_AUDIENCE"), Subject: env("GARM_OIDC_QUALIFY_SUBJECT")}
	nonce, validAudience := strings.CutPrefix(enroll.Audience, "https://garm-oidc-qualification.invalid/")
	if !ciOIDCText(enroll.Subject, 1024) || !validAudience || !segment.MatchString(nonce) {
		t.Fatal("missing an independently approved subject and qualification-only audience")
	}
	run, attempt, check := pos(env("GITHUB_RUN_ID")), pos(env("GITHUB_RUN_ATTEMPT")), pos(env("GARM_OIDC_QUALIFY_CHECK_RUN_ID"))
	callerRef, callerSHA := env("GITHUB_WORKFLOW_REF"), env("GITHUB_WORKFLOW_SHA")
	jobRef, jobSHA := env("GARM_OIDC_QUALIFY_JOB_REF"), env("GARM_OIDC_QUALIFY_JOB_SHA")
	kind := env("GARM_OIDC_QUALIFY_KIND")
	switch kind {
	case "direct":
		if callerRef != jobRef || callerSHA != jobSHA {
			t.Fatal("direct job context disagrees with caller context")
		}
	case "reusable":
		shaA, shaB := env("GARM_OIDC_QUALIFY_REUSABLE_A"), env("GARM_OIDC_QUALIFY_REUSABLE_B")
		if !ciSHA(shaA) || !ciSHA(shaB) || shaA == shaB {
			t.Fatal("reviewed reusable qualification revisions must be distinct full SHAs")
		}
		var expected string
		switch attempt {
		case 1, 2:
			expected = shaA
		case 3:
			expected = shaB
		default:
			t.Fatal("rerun is outside the approved A/A/B qualification sequence")
		}
		if jobSHA != expected || jobRef == callerRef {
			t.Fatal("reusable job context did not observe the expected reviewed revision")
		}
	default:
		t.Fatal("unknown disposable job type")
	}
	actionsToken := env("GARM_OIDC_QUALIFY_ACTIONS_READ")
	requestBearer := env("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if !ciOIDCText(actionsToken, 16384) || !ciOIDCText(requestBearer, 32768) || actionsToken == requestBearer {
		t.Fatal("missing separate job-scoped GitHub credentials")
	}
	tokenRequestURL := env("ACTIONS_ID_TOKEN_REQUEST_URL")
	if _, err := ciDisposableOIDCURL(tokenRequestURL, enroll.Audience); err != nil {
		t.Fatal("unsupported GitHub token request URL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	// Do not inherit a proxy, follow redirects or log provider responses.
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	keys, err := ciReadOIDCKeys(ctx, httpClient, time.Now)
	if err != nil {
		t.Fatal("GitHub signing keys unavailable")
	}
	token, err := ciDisposableRequestOIDC(ctx, httpClient, tokenRequestURL, enroll.Audience, requestBearer)
	if err != nil {
		t.Fatal("GitHub did not return a bounded qualification assertion")
	}
	v, err := keys.verify(token, enroll, time.Now())
	if err != nil {
		t.Fatal("issued assertion did not pass the controller verifier")
	}
	c := v.claims
	if c.runID != run || c.attempt != attempt || c.checkRunID != check || c.workflowRef != callerRef || c.workflowSHA != callerSHA {
		t.Fatal("signed caller/job identities disagree with independent runner context")
	}
	switch kind {
	case "direct":
		if c.jobWorkflowRef != "" || c.jobWorkflowSHA != "" {
			if c.jobWorkflowRef == c.workflowRef && c.jobWorkflowSHA == c.workflowSHA {
				t.Fatal("unsupported hosted direct-job self locator; review claim contract before rollout")
			}
			t.Fatal("direct job unexpectedly asserts a different reusable locator")
		}
	case "reusable":
		if c.jobWorkflowRef != jobRef || c.jobWorkflowSHA != jobSHA {
			t.Fatal("signed reusable locator disagrees with actual job context")
		}
	}

	sys, err := x509.SystemCertPool()
	if err != nil || sys == nil {
		t.Fatal("GitHub REST TLS trust unavailable")
	}
	gh, err := NewCIHealthGitHub(ciDefinitionGitHubAPI, "github.com", "disposable-actions-read", func(ctx context.Context, ref string) (string, error) {
		if ctx.Err() != nil || ref != "disposable-actions-read" {
			return "", ErrObservation
		}
		return actionsToken, nil
	}, &tls.Config{RootCAs: sys}, []Repository{repo.Repository})
	if err != nil {
		t.Fatal("disposable Actions reader refused")
	}
	defer gh.Close()
	source, err := NewCIHealthSource(gh, []CIRepository{repo})
	if err != nil {
		t.Fatal("disposable Actions scope refused")
	}
	observed, err := source.ReadCIAttempt(ctx, repo.GarmID, run, attempt)
	if err != nil {
		t.Fatal("GitHub did not confirm the exact attempt")
	}
	meta, err := source.ReadCIAttemptDefinitionInputs(ctx, observed)
	if err != nil {
		t.Fatal("GitHub did not confirm stable exact-attempt job/reference observations")
	}
	bound, err := ciBindJobDefinition(repo, meta, c)
	if err != nil || bound.jobID <= 0 || bound.checkRunID != check || bound.caller.commit != callerSHA ||
		((kind == "reusable") != (bound.reusable != nil)) || (bound.reusable != nil && bound.reusable.commit != jobSHA) || ctx.Err() != nil || !time.Now().Before(v.expires) {
		t.Fatal("signed definition did not join the exact GitHub REST attempt")
	}
	// Only report matching identities/phase as booleans, never identifiers, claims,
	// hashes, request URLs or credential material from the running workflow.
	t.Log("GitHub JWT verified; job context, exact REST attempt and reviewed workflow revision match")
}

const ciDisposableTokenHost = "vstoken.actions.githubusercontent.com"

const ciDisposableTokenUUID = `[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}`

// GitHub documents this token service and /_apis namespace. The runner
// receives its full route from GitHub; no hosted route compatibility is
// assumed until a disposable runner confirms it. Refuse every other shape
// rather than sending the job bearer to a different workflow service.
var ciDisposableIDTokenPath = regexp.MustCompile(`^/_apis/distributedtask/hubs/Actions/plans/` + ciDisposableTokenUUID + `/jobs/` + ciDisposableTokenUUID + `/idtoken$`)

func ciDisposableOIDCURL(raw, audience string) (string, error) {
	if len(raw) == 0 || len(raw) > 4096 {
		return "", ErrObservation
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != u.Hostname() || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" || u.Path == "" || u.Path == "/" {
		return "", ErrObservation
	}
	if u.Host != ciDisposableTokenHost || !ciDisposableIDTokenPath.MatchString(u.Path) || u.RawQuery != "api-version=2.0" {
		return "", ErrObservation
	}
	u.RawQuery += "&audience=" + url.QueryEscape(audience)
	return u.String(), nil
}

func ciDisposableRequestOIDC(ctx context.Context, client *http.Client, rawURL, audience, bearer string) (string, error) {
	tokenURL, err := ciDisposableOIDCURL(rawURL, audience)
	if err != nil {
		return "", ErrObservation
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL, nil)
	if err != nil {
		return "", ErrObservation
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", ErrObservation
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", ErrObservation
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, ciOIDCMaxJWT+1025))
	if err != nil || len(raw) > ciOIDCMaxJWT+1024 {
		return "", ErrObservation
	}
	defer clear(raw)
	var b struct {
		Value string `json:"value"`
	}
	if ciObject(raw, &b, "value") != nil || !ciOIDCText(b.Value, ciOIDCMaxJWT) {
		return "", ErrObservation
	}
	return b.Value, nil
}

func TestCIDisposableOIDCRequestURL(t *testing.T) {
	const aud = "https://garm-oidc-qualification.invalid/unit"
	const path = "/_apis/distributedtask/hubs/Actions/plans/01234567-89ab-cdef-0123-456789abcdef/jobs/01234567-89ab-cdef-0123-456789abcdef/idtoken"
	const exact = "https://" + ciDisposableTokenHost + path + "?api-version=2.0"
	allowed, err := ciDisposableOIDCURL(exact, aud)
	if err != nil {
		t.Fatal("canonical synthetic token-service route refused")
	}
	u, err := url.Parse(allowed)
	if err != nil || u.Query().Get("audience") != aud || u.Query().Get("api-version") != "2.0" {
		t.Fatal("audience was not bound")
	}
	for _, raw := range []string{
		"http://" + ciDisposableTokenHost + path + "?api-version=2.0",
		"https://" + ciDisposableTokenHost + ":443" + path + "?api-version=2.0",
		"https://" + ciDisposableTokenHost + ".example" + path + "?api-version=2.0",
		"https://foo." + ciDisposableTokenHost + path + "?api-version=2.0",
		"https://user@" + ciDisposableTokenHost + path + "?api-version=2.0",
		"https://results-receiver.actions.githubusercontent.com" + path + "?api-version=2.0",
		"https://pipelines.actions.githubusercontent.com" + path + "?api-version=2.0",
		"https://run-actions-3-azure-eastus.actions.githubusercontent.com" + path + "?api-version=2.0",
		"https://" + ciDisposableTokenHost + "/_apis/health?api-version=2.0",
		"https://" + ciDisposableTokenHost + "/_apis/oauth2/token?api-version=2.0",
		"https://" + ciDisposableTokenHost + "/_apis/cache/idtoken?api-version=2.0",
		strings.Replace(exact, "/idtoken", "/oidctoken", 1),
		strings.Replace(exact, "/idtoken", "/%69dtoken", 1),
		strings.Replace(exact, "/idtoken", "/idtoken/../other", 1),
		strings.Replace(exact, "/idtoken", "/idtoken/", 1),
		strings.Replace(exact, "api-version=2.0", "api-version=1.0", 1),
		exact + "&AuDience=other", exact + "&unexpected=true", exact + "#fragment",
	} {
		if _, err := ciDisposableOIDCURL(raw, aud); err == nil {
			t.Fatal("unsafe or unconfirmed request URL accepted")
		}
		client := &http.Client{Transport: ciOIDCTestClient(func(*http.Request) (*http.Response, error) {
			t.Fatal("invalid token destination reached the HTTP transport")
			return nil, ErrObservation
		})}
		if _, err := ciDisposableRequestOIDC(t.Context(), client, raw, aud, "synthetic-bearer"); err != ErrObservation {
			t.Fatal("credential request did not fail closed")
		}
	}
}
