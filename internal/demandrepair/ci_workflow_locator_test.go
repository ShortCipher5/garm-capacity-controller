package demandrepair

import "testing"

func TestBindJobDefinitionUsesWorkflowCommitNotPRHead(t *testing.T) {
	// The hosted PR run reported the source head below in REST but checked
	// out the merge ref. The fixture's signed workflow commit is synthetic;
	// no OIDC token was observed for that run.
	const (
		prHead         = "6be974633e17a66e5c1c18f195af7bbd59240345"
		merge          = "c5caf48291b7fa18b8294d4e87f8f6bc2a988cc0"
		workflowCommit = "1123456789abcdef0123456789abcdef01234567"
	)
	r := CIRepository{GitHubID: 102, Repository: Repository{Owner: "ShortCipher5", Name: "garm-capacity-controller"}}
	d := CIAttemptDefinitionInputs{RepositoryID: r.GitHubID, RunID: 46320030434, Attempt: 1,
		ReportedWorkflowPath: ".github/workflows/hosted-incus-smoke.yml@refs/pull/433/merge",
		Jobs:                 []CIJobCheckLink{{141525752254, 141525752254 + 20}, {400, 500}},
	}
	c := ciAuthenticatedWorkflowClaims{repositoryID: r.GitHubID, runID: d.RunID, attempt: 1,
		checkRunID: d.Jobs[0].CheckRunID, workflowRef: "ShortCipher5/garm-capacity-controller/.github/workflows/hosted-incus-smoke.yml@refs/pull/433/merge", workflowSHA: workflowCommit}
	got, err := ciBindJobDefinition(r, d, c)
	if err != nil || got.jobID != d.Jobs[0].JobID || got.checkRunID != c.checkRunID || got.caller.commit != workflowCommit || got.caller.commit == merge || got.caller.commit == prHead || got.reusable != nil {
		t.Fatalf("unexpected locator: %+v, %v", got, err)
	}
	for name, mut := range map[string]func(*ciAuthenticatedWorkflowClaims){
		"numeric job ID is not the check ID": func(c *ciAuthenticatedWorkflowClaims) { c.checkRunID = d.Jobs[0].JobID },
		"different attempt":                  func(c *ciAuthenticatedWorkflowClaims) { c.attempt = 2 },
		"wrong run":                          func(c *ciAuthenticatedWorkflowClaims) { c.runID++ },
		"same name different repository ID":  func(c *ciAuthenticatedWorkflowClaims) { c.repositoryID++ },
		"other workflow file": func(c *ciAuthenticatedWorkflowClaims) {
			c.workflowRef = "ShortCipher5/garm-capacity-controller/.github/workflows/other.yml@refs/pull/433/merge"
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := c
			mut(&bad)
			if got, err := ciBindJobDefinition(r, d, bad); err == nil || got.jobID != 0 {
				t.Fatalf("accepted mismatched claims: %+v", got)
			}
		})
	}
}

func TestBindJobDefinitionReusableRequiresMatchingResolvedReference(t *testing.T) {
	r := CIRepository{GitHubID: 1, Repository: Repository{Owner: "owner", Name: "repo"}}
	d := CIAttemptDefinitionInputs{RepositoryID: 1, RunID: 2, Attempt: 3, ReportedWorkflowPath: ".github/workflows/ci.yml",
		ReferencesReported: true, Jobs: []CIJobCheckLink{{4, 5}},
		ReferencedWorkflows: []CIReferencedWorkflow{{Path: "lib/actions/.github/workflows/base.yml@main", SHA: defSHA, Ref: "refs/heads/main"}},
	}
	c := ciAuthenticatedWorkflowClaims{repositoryID: 1, runID: 2, attempt: 3, checkRunID: 5,
		workflowRef: "owner/repo/.github/workflows/ci.yml@refs/heads/main", workflowSHA: "1123456789abcdef0123456789abcdef01234567"}
	if got, err := ciBindJobDefinition(r, d, c); err != nil || got.reusable != nil || got.caller.commit != c.workflowSHA {
		t.Fatalf("direct push: %+v, %v", got, err)
	}
	c.jobWorkflowRef, c.jobWorkflowSHA = "lib/actions/.github/workflows/base.yml@refs/heads/main", defSHA
	if got, err := ciBindJobDefinition(r, d, c); err != nil || got.reusable == nil || got.reusable.commit != defSHA || got.caller.commit == got.reusable.commit {
		t.Fatalf("reusable workflow: %+v, %v", got, err)
	}
	c.jobWorkflowSHA = c.workflowSHA
	if _, err := ciBindJobDefinition(r, d, c); err == nil {
		t.Fatal("accepted conflicting reusable SHA")
	}
	c.jobWorkflowSHA = ""
	if _, err := ciBindJobDefinition(r, d, c); err == nil {
		t.Fatal("accepted a partial reusable claim")
	}
}
