package demandrepair

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type ciOIDCTestClient func(*http.Request) (*http.Response, error)

func (f ciOIDCTestClient) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestCIWorkflowOIDC(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	b64 := base64.RawURLEncoding.EncodeToString
	jwk := fmt.Sprintf(`{"kty":"RSA","kid":"fixture","use":"sig","alg":"RS256","e":"AQAB","n":%q}`, b64(private.N.Bytes()))
	set := "{\"keys\":[" + jwk + "]}"
	status := 200
	client := &http.Client{Transport: ciOIDCTestClient(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != ciOIDCJWKS || r.Method != http.MethodGet || len(r.Header) != 0 {
			t.Fatalf("unexpected outbound request")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(set)), Header: http.Header{}}, nil
	})}
	fetch := func() (*ciOIDCKeys, error) {
		return ciReadOIDCKeys(context.Background(), client, func() time.Time { return now })
	}
	keys, err := fetch()
	if err != nil {
		t.Fatal(err)
	}
	e := ciOIDCEnrollment{Repo: CIRepository{Repository: Repository{Host: "github.com", Owner: "org", Name: "repo"}, GitHubID: 101}, OwnerID: 91, Audience: "garm:workflow-metadata", Subject: "repo:org/repo:ref:refs/heads/main"}
	h := map[string]any{"alg": "RS256", "typ": "JWT", "kid": "fixture"}
	claims := map[string]any{"iss": ciOIDCIssuer, "aud": e.Audience, "sub": e.Subject, "jti": "test-a", "iat": now.Unix() - 10, "nbf": now.Unix() - 20, "exp": now.Unix() + 290, "repository_id": "101", "repository_owner_id": "91", "repository": "org/repo", "run_id": "301", "run_attempt": "2", "check_run_id": 501, "workflow_ref": "org/repo/.github/workflows/ci.yml@refs/heads/main", "workflow_sha": strings.Repeat("1", 40)}
	marshal := func(x any) []byte {
		b, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sign := func(header, body []byte) string {
		p := b64(header) + "." + b64(body)
		sum := sha256.Sum256([]byte(p))
		sig, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return p + "." + b64(sig)
	}
	token := sign(marshal(h), marshal(claims))
	v, err := keys.verify(token, e, now)
	if err != nil || v.claims.checkRunID != 501 || v.claims.repositoryID != 101 || v.replayKey == [32]byte{} || !v.expires.Equal(now.Add(290*time.Second)) {
		t.Fatalf("valid fixture: %v", err)
	}
	def := CIAttemptDefinitionInputs{RepositoryID: 101, RunID: 301, Attempt: 2, ReportedWorkflowPath: ".github/workflows/ci.yml", Jobs: []CIJobCheckLink{{401, 501}}}
	if joined, err := ciBindJobDefinition(e.Repo, def, v.claims); err != nil || joined.jobID != 401 || joined.caller.commit != claims["workflow_sha"] {
		t.Fatal("fixture must join exact REST attempt")
	}
	clone := func(m map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	reject := func(token string, e ciOIDCEnrollment, at time.Time) {
		t.Helper()
		got, err := keys.verify(token, e, at)
		if err == nil || got != (ciVerifiedOIDC{}) {
			t.Fatal("invalid fixture accepted")
		}
	}
	for _, c := range []struct {
		k string
		v any
	}{
		{"iss", "other"}, {"aud", "wrong"}, {"aud", []string{e.Audience, "other"}}, {"sub", "other"}, {"jti", ""}, {"repository", "org/other"}, {"repository_owner_id", "92"}, {"repository_id", "0101"}, {"run_id", 0}, {"run_attempt", 1.5}, {"check_run_id", nil}, {"exp", now.Unix()}, {"exp", now.Unix() + 901}, {"iat", now.Unix() + 1}, {"nbf", now.Unix() + 1}, {"workflow_ref", "other/repo/.github/workflows/ci.yml@main"}, {"workflow_sha", "wrong"}, {"job_workflow_ref", nil}, {"job_workflow_sha", strings.Repeat("1", 40)}, {"Job_Workflow_Ref", "unknown"},
	} {
		t.Run("claim_"+c.k, func(t *testing.T) { m := clone(claims); m[c.k] = c.v; reject(sign(marshal(h), marshal(m)), e, now) })
	}
	for _, p := range []struct {
		k string
		v any
	}{{"alg", "HS256"}, {"kid", "other"}, {"typ", "other"}, {"jku", "unexpected"}, {"crit", []string{"custom"}}} {
		t.Run("header_"+p.k, func(t *testing.T) { m := clone(h); m[p.k] = p.v; reject(sign(marshal(m), marshal(claims)), e, now) })
	}
	b := string(marshal(claims))
	reject(sign(marshal(h), []byte(`{"iss":"other",`+b[1:])), e, now)
	parts := strings.Split(token, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sig[0] ^= 1
	parts[2] = b64(sig)
	reject(strings.Join(parts, "."), e, now)
	reject(token, e, now.Add(ciOIDCKeyTTL))
	reject(token, e, now.Add(-time.Second))
	for _, bad := range []string{`{"keys":[]}`, `{"keys":[` + jwk + "," + jwk + "]}", strings.Repeat("x", ciOIDCMaxJWKS+1)} {
		set = bad
		if out, err := fetch(); err == nil || out != nil {
			t.Fatal("invalid JWKS accepted")
		}
	}
	status = 302
	set = "{\"keys\":[" + jwk + "]}"
	if _, err := fetch(); err == nil {
		t.Fatal("redirect response accepted")
	}
}
