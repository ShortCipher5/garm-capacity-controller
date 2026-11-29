package demandrepair

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	ciOIDCIssuer  = "https://token.actions.githubusercontent.com"
	ciOIDCJWKS    = ciOIDCIssuer + "/.well-known/jwks"
	ciOIDCKeyTTL  = 5 * time.Minute
	ciOIDCMaxJWT  = 32 << 10
	ciOIDCMaxJWKS = 128 << 10
)

// Issuer and key source are fixed. Key selection never makes network requests.
// Refresh this immutable snapshot on a trusted schedule, never in response to
// a token-supplied URL or a stream of unknown kids. A stale snapshot fails closed.
type ciOIDCKeys struct {
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

func ciFetchOIDCKeys(ctx context.Context) (*ciOIDCKeys, error) {
	return ciReadOIDCKeys(ctx, &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		time.Now)
}

func ciReadOIDCKeys(ctx context.Context, client *http.Client, clock func() time.Time) (*ciOIDCKeys, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ciOIDCJWKS, nil)
	if err != nil {
		return nil, ErrObservation
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, ErrObservation
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ErrObservation
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, ciOIDCMaxJWKS+1))
	if err != nil || len(raw) > ciOIDCMaxJWKS {
		return nil, ErrObservation
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if ciObject(raw, &set, "keys") != nil || len(set.Keys) == 0 || len(set.Keys) > 32 {
		return nil, ErrObservation
	}
	out := &ciOIDCKeys{keys: make(map[string]*rsa.PublicKey), fetched: clock()}
	for _, raw := range set.Keys {
		var j struct{ Kty, Use, Alg, Kid, N, E string }
		if ciObject(raw, &j, "kty", "use", "alg", "kid", "n", "e") != nil {
			return nil, ErrObservation
		}
		if j.Kty != "RSA" || j.Use != "sig" || j.Alg != "RS256" {
			continue
		}
		if !ciOIDCText(j.Kid, 128) || out.keys[j.Kid] != nil || j.E != "AQAB" {
			return nil, ErrObservation
		}
		n, ok := ciOIDCDecode(j.N)
		if !ok || len(n) < 256 || len(n) > 512 || n[0] == 0 {
			return nil, ErrObservation
		}
		mod := new(big.Int).SetBytes(n)
		if mod.BitLen() < 2048 || mod.Bit(0) == 0 {
			return nil, ErrObservation
		}
		out.keys[j.Kid] = &rsa.PublicKey{N: mod, E: 65537}
	}
	if len(out.keys) == 0 {
		return nil, ErrObservation
	}
	return out, nil
}

// All enrollment values are operator-configured, never taken from the
// request. Accept only the named issuer and one exact audience and subject.
// Numeric repo AND owner identities protect against transfers/name reuse.
type ciOIDCEnrollment struct {
	Repo              CIRepository
	OwnerID           int64
	Audience, Subject string
}
type ciVerifiedOIDC struct {
	claims ciAuthenticatedWorkflowClaims
	// An ingress must atomically claim replayKey with its durable receipt before
	// accepting evidence. This primitive does not provide cross-process replay protection.
	replayKey [32]byte
	expires   time.Time
}

func ciOIDCText(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}
func ciOIDCDecode(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return b, err == nil && len(b) > 0 && base64.RawURLEncoding.EncodeToString(b) == s
}
func ciOIDCNum(raw json.RawMessage) int64 {
	s := string(raw)
	if len(s) > 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	v, e := strconv.ParseInt(s, 10, 64)
	if e != nil || v <= 0 || strconv.FormatInt(v, 10) != s {
		return 0
	}
	return v
}

func (s *ciOIDCKeys) verify(token string, e ciOIDCEnrollment, now time.Time) (ciVerifiedOIDC, error) {
	fail := func() (ciVerifiedOIDC, error) { return ciVerifiedOIDC{}, ErrObservation }
	if s == nil || now.Before(s.fetched) || !now.Before(s.fetched.Add(ciOIDCKeyTTL)) || len(token) > ciOIDCMaxJWT || strings.Count(token, ".") != 2 ||
		e.Repo.Host != "github.com" || e.OwnerID <= 0 || e.Repo.GitHubID <= 0 || !ciOIDCText(e.Audience, 512) || !ciOIDCText(e.Subject, 1024) {
		return fail()
	}
	parts := strings.Split(token, ".")
	hdr, ok := ciOIDCDecode(parts[0])
	if !ok || len(hdr) > 2048 {
		return fail()
	}
	var h map[string]json.RawMessage
	if ciObject(hdr, &h) != nil {
		return fail()
	}
	for k := range h {
		switch k {
		case "alg", "typ", "kid", "x5t":
		default:
			return fail()
		}
	}
	var alg, typ, kid string
	if json.Unmarshal(h["alg"], &alg) != nil || alg != "RS256" || json.Unmarshal(h["typ"], &typ) != nil || typ != "JWT" || json.Unmarshal(h["kid"], &kid) != nil || !ciOIDCText(kid, 128) {
		return fail()
	}
	key := s.keys[kid]
	if key == nil {
		return fail()
	}
	sig, ok := ciOIDCDecode(parts[2])
	if !ok || len(sig) != key.Size() {
		return fail()
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil {
		return fail()
	}
	body, ok := ciOIDCDecode(parts[1])
	if !ok {
		return fail()
	}
	var m map[string]json.RawMessage
	if ciObject(body, &m, "iss", "aud", "sub", "jti", "iat", "nbf", "exp", "repository", "repository_owner_id", "repository_id", "run_id", "run_attempt", "check_run_id", "workflow_ref", "workflow_sha", "job_workflow_ref", "job_workflow_sha") != nil {
		return fail()
	}
	str := func(k string) string {
		var v string
		if json.Unmarshal(m[k], &v) != nil {
			return ""
		}
		return v
	}
	date := func(k string) int64 {
		var n int64
		if json.Unmarshal(m[k], &n) != nil {
			return 0
		}
		return n
	}
	iat, nbf, exp := date("iat"), date("nbf"), date("exp")
	if str("iss") != ciOIDCIssuer || str("aud") != e.Audience || str("sub") != e.Subject || !ciOIDCText(str("jti"), 256) ||
		iat <= 0 || nbf <= 0 || exp <= 0 || iat > now.Unix() || nbf > now.Unix() || exp <= now.Unix() || exp <= iat || exp <= nbf || exp-iat > 900 ||
		ciOIDCNum(m["repository_owner_id"]) != e.OwnerID || ciOIDCNum(m["repository_id"]) != e.Repo.GitHubID || !strings.EqualFold(str("repository"), e.Repo.Owner+"/"+e.Repo.Name) {
		return fail()
	}
	c := ciAuthenticatedWorkflowClaims{repositoryID: e.Repo.GitHubID, runID: ciOIDCNum(m["run_id"]), attempt: ciOIDCNum(m["run_attempt"]), checkRunID: ciOIDCNum(m["check_run_id"]),
		workflowRef: str("workflow_ref"), workflowSHA: str("workflow_sha"), jobWorkflowRef: str("job_workflow_ref"), jobWorkflowSHA: str("job_workflow_sha")}
	caller, _, ok := ciParseWorkflowLocator(c.workflowRef, c.workflowSHA)
	if !ok || !strings.EqualFold(caller.repository, e.Repo.Owner+"/"+e.Repo.Name) || c.runID == 0 || c.attempt == 0 || c.checkRunID == 0 {
		return fail()
	}
	if m["job_workflow_ref"] != nil || m["job_workflow_sha"] != nil {
		if _, _, ok := ciParseWorkflowLocator(c.jobWorkflowRef, c.jobWorkflowSHA); !ok {
			return fail()
		}
	}
	return ciVerifiedOIDC{claims: c, replayKey: sha256.Sum256([]byte(ciOIDCIssuer + "\x00" + str("jti"))), expires: time.Unix(exp, 0).UTC()}, nil
}
