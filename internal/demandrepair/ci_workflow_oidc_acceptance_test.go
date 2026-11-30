package demandrepair

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Replay the documented GitHub.com wire shapes with local RSA test keys.
// This deliberately does not call GitHub, mint a hosted ID token, depend on
// live enrollment, or store a token. See docs/workflow-oidc-qualification.md.
func TestCIWorkflowOIDCAcceptanceGitHubShapeAndRerun(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1784332800, 0).UTC()
	keys := &ciOIDCKeys{fetched: now, keys: map[string]*rsa.PublicKey{"synthetic-key": &private.PublicKey}}
	const repoID int64 = 9007199254740993
	const ownerID int64 = 9007199254740995
	const runID int64 = 9007199254740997
	const callerPath = ".github/workflows/caller.yml"
	const reusablePath = "example/ci-library/.github/workflows/build.yml"
	const selector = "refs/heads/qualify"
	const audience = "https://qualifier.invalid/garm-ci"
	repo := CIRepository{Repository: Repository{GarmID: "fixture", Host: "github.com", Owner: "example", Name: "caller"}, GitHubID: repoID}
	immutableSubject := fmt.Sprintf("repo:example@%d/caller@%d:ref:refs/heads/main", ownerID, repoID)
	legacySubject := "repo:example/caller:ref:refs/heads/main"
	environmentSubject := "repo:example/caller:environment:QA%3AV1"
	callerSHA, eventSHA := strings.Repeat("a", 40), strings.Repeat("e", 40)
	reusableA, reusableB := strings.Repeat("b", 40), strings.Repeat("c", 40)

	type snapshot struct {
		attempt, job, check int64
		sha                 string
	}
	initial := snapshot{1, 901, 9007199254740999, reusableA}
	// An independent job in attempt one did not rerun in attempt two.
	sibling := snapshot{1, 902, 9007199254741001, reusableA}
	// After advancing the reusable branch from A to B, a selected job rerun
	// is expected to use A; a full rerun is expected to resolve B.
	selected := snapshot{2, 950, 9007199254741003, reusableA}
	rerunAll := snapshot{3, 970, 9007199254741005, reusableB}
	type scenario struct {
		name, tokenSubject, enrolledSubject string
		token, rest                         snapshot
		variant                             string
		want                                string
	}
	cases := []scenario{
		{"legacy direct", "", legacySubject, initial, initial, "direct", "direct"},
		{"immutable selected rerun", "", immutableSubject, selected, selected, "numeric check", reusableA},
		{"rerun all advances called commit", "", immutableSubject, rerunAll, rerunAll, "", reusableB},
		{"percent-encoded environment subject matches exactly", "", environmentSubject, selected, selected, "environment", reusableA},
		{"legacy is not an alias for immutable", legacySubject, immutableSubject, selected, selected, "", ""},
		{"environment subject cannot be decoded", environmentSubject, "repo:example/caller:environment:QA:V1", selected, selected, "", ""},
		{"attempt one assertion cannot be used on selected rerun", "", immutableSubject, initial, selected, "", ""},
		{"non-rerun sibling cannot appear in attempt two", "", immutableSubject, snapshot{2, sibling.job, sibling.check, reusableA}, selected, "", ""},
		{"branch tip cannot stand in for selected rerun source", "", immutableSubject, snapshot{2, selected.job, selected.check, reusableB}, selected, "", ""},
		{"old commit cannot stand in for full rerun source", "", immutableSubject, snapshot{3, rerunAll.job, rerunAll.check, reusableA}, rerunAll, "", ""},
		{"same repo and commit in wrong called file", "", immutableSubject, selected, selected, "other called file", ""},
		{"ambiguous resolved selectors", "", immutableSubject, selected, selected, "duplicate reference positions", ""},
		{"exact attempt list omits references", "", immutableSubject, selected, selected, "missing references", ""},
		{"exact attempt list returns empty references", "", immutableSubject, selected, selected, "empty references", ""},
		{"check run claim must not be inferred from job ID", "", immutableSubject, selected, selected, "missing check", ""},
		{"current unsupported direct-job locator shape fails closed", "", immutableSubject, selected, selected, "direct self locator", ""},
	}
	base64url := base64.RawURLEncoding
	header := base64url.EncodeToString([]byte(`{"typ":"JWT","alg":"RS256","x5t":"synthetic-thumbprint","kid":"synthetic-key"}`))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			subject := tc.tokenSubject
			if subject == "" {
				subject = tc.enrolledSubject
			}
			enroll := ciOIDCEnrollment{Repo: repo, OwnerID: ownerID, Audience: audience, Subject: tc.enrolledSubject}
			claims := map[string]any{
				"iss": ciOIDCIssuer, "aud": audience, "sub": subject,
				"jti": fmt.Sprintf("synthetic-%d-%d", tc.token.attempt, tc.token.check),
				// Time claims are numbers; GitHub's documented example includes
				// backdated nbf. Run/repository IDs and attempt are decimal strings.
				"iat": now.Unix() - 10, "nbf": now.Unix() - 610, "exp": now.Unix() + 290,
				"repository": "example/caller", "repository_id": fmt.Sprint(repoID), "repository_owner": "example", "repository_owner_id": fmt.Sprint(ownerID),
				"run_id": fmt.Sprint(runID), "run_attempt": fmt.Sprint(tc.token.attempt), "run_number": "17", "check_run_id": fmt.Sprint(tc.token.check),
				"workflow": "Qualification", "workflow_ref": "example/caller/" + callerPath + "@refs/heads/main", "workflow_sha": callerSHA,
				"sha": eventSHA, "ref": "refs/heads/main", "ref_type": "branch", "head_ref": "", "base_ref": "",
				"event_name": "workflow_dispatch", "runner_environment": "github-hosted", "repository_visibility": "private",
				"actor": "fixture-actor", "actor_id": "69", "repo_property_data_classification": "non-sensitive",
			}
			if tc.variant != "direct" {
				claims["job_workflow_ref"] = reusablePath + "@" + selector
				claims["job_workflow_sha"] = tc.token.sha
			}
			switch tc.variant {
			case "numeric check":
				claims["check_run_id"] = tc.token.check
			case "missing check":
				delete(claims, "check_run_id")
			case "environment":
				claims["environment"] = "QA:V1"
			case "direct self locator":
				claims["job_workflow_ref"] = claims["workflow_ref"]
				claims["job_workflow_sha"] = claims["workflow_sha"]
			}
			payload, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			signingInput := header + "." + base64url.EncodeToString(payload)
			sum := sha256.Sum256([]byte(signingInput))
			sig, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, sum[:])
			if err != nil {
				t.Fatal(err)
			}
			v, err := keys.verify(signingInput+"."+base64url.EncodeToString(sig), enroll, now)
			if err != nil {
				// Verify known negative fixtures fail at the intended boundary.
				if tc.name == "legacy is not an alias for immutable" || tc.name == "environment subject cannot be decoded" || tc.variant == "missing check" {
					return
				}
				t.Fatal("valid synthetic OIDC shape rejected")
			}
			if tc.name == "legacy is not an alias for immutable" || tc.name == "environment subject cannot be decoded" || tc.variant == "missing check" {
				t.Fatal("wrong or incomplete signed identity accepted")
			}
			ref := CIReferencedWorkflow{Path: reusablePath + "@qualify", Ref: selector, SHA: tc.rest.sha}
			refs := []CIReferencedWorkflow{ref}
			switch tc.variant {
			case "direct", "direct self locator", "empty references":
				refs = []CIReferencedWorkflow{}
			case "other called file":
				refs[0].Path = strings.Replace(ref.Path, "/build.yml", "/other.yml", 1)
			case "duplicate reference positions":
				refs = append(refs, CIReferencedWorkflow{Path: reusablePath + "@" + selector, Ref: selector, SHA: tc.rest.sha})
			}
			refsJSON, err := json.Marshal(refs)
			if err != nil {
				t.Fatal(err)
			}
			if tc.variant == "missing references" {
				refsJSON = nil
			}
			d := ciProjectDefinition(json.RawMessage(fmt.Sprintf("%q", callerPath+"@main")), refsJSON)
			if !d.ok {
				t.Fatal("exact-attempt fixture is not a valid REST projection")
			}
			// Match the independently observed link, not job display name nor
			// lexical/numeric equality between check-run ID and REST job ID.
			const prefix = "https://api.github.com/repos/example/caller/check-runs/"
			url := prefix + fmt.Sprint(tc.rest.check)
			check, ok := ciCheckID(prefix, &url)
			if !ok {
				t.Fatal("bad REST check-run fixture")
			}
			in := CIAttemptDefinitionInputs{RepositoryID: repoID, WorkflowID: 77, RunID: runID, Attempt: tc.rest.attempt, ReportedWorkflowPath: d.path,
				ReferencesReported: d.reported, ReferencedWorkflows: d.refs, Jobs: []CIJobCheckLink{{tc.rest.job, check}}}
			b, err := ciBindJobDefinition(repo, in, v.claims)
			if tc.want == "" {
				if err == nil || b != (ciBoundJobDefinition{}) {
					t.Fatal("unproved job binding accepted")
				}
				return
			}
			if err != nil || b.jobID != tc.rest.job || b.checkRunID != tc.rest.check || b.caller.commit != callerSHA || b.caller.commit == eventSHA || b.caller.path != callerPath {
				t.Fatal("qualified caller and exact job not returned")
			}
			if tc.want == "direct" {
				if b.reusable != nil {
					t.Fatal("direct job gained a reusable workflow")
				}
			} else if b.reusable == nil || b.reusable.commit != tc.want || b.reusable.repository != "example/ci-library" || b.reusable.path != ".github/workflows/build.yml" {
				t.Fatal("called workflow not bound to that attempt's resolved commit")
			}
		})
	}
}
