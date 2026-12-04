package demandrepair

import (
	"context"
	"testing"
	"time"
)

func TestBindSealedJobDefinitionUsesOnlyExactSourceAndPrivateSnapshot(t *testing.T) {
	ctx := context.Background()
	now := ciArtifactNow()
	r := CIRepository{GitHubID: 1, Repository: Repository{Owner: "owner", Name: "repo", GarmID: "enrolled"}}
	source := &CIHealthSource{byGarm: map[string]CIRepository{r.GarmID: r}}
	attempt := CIAttempt{
		source: source, repository: r, run: CIRun{RunID: 2, Attempt: 3, WorkflowID: 4},
		at: now.wall, minted: now.monotonic,
	}
	seal := &ciWorkflowDefinitionSeal{
		attempt: attempt, observed: now,
		path: ".github/workflows/ci.yml", jobs: []CIJobCheckLink{{JobID: 5, CheckRunID: 6}},
	}
	snapshot := CIAttemptDefinitionInputs{
		workflowJobSeal: seal, RepositoryID: 999, RunID: 999, Attempt: 999,
		ReportedWorkflowPath: ".github/workflows/forged.yml",
		Jobs:                 []CIJobCheckLink{{JobID: 999, CheckRunID: 6}, {JobID: 999, CheckRunID: 7}},
	}
	claims := ciAuthenticatedWorkflowClaims{
		repositoryID: 1, runID: 2, attempt: 3, checkRunID: 6,
		workflowRef: "owner/repo/.github/workflows/ci.yml@refs/heads/main", workflowSHA: defSHA,
	}
	got, err := ciBindSealedJobDefinition(ctx, source, snapshot, claims, now)
	if err != nil || got.jobID != 5 || got.caller.commit != defSHA {
		t.Fatalf("join from the private snapshot: %+v, %v", got, err)
	}
	assertRejected := func(ctx context.Context, src *CIHealthSource, d CIAttemptDefinitionInputs, c ciAuthenticatedWorkflowClaims, tick ciArtifactTick) {
		t.Helper()
		if _, err := ciBindSealedJobDefinition(ctx, src, d, c, tick); err == nil {
			t.Fatal("accepted absent, expired, substituted or inconsistent evidence")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	assertRejected(cancelled, source, snapshot, claims, now)
	assertRejected(ctx, &CIHealthSource{byGarm: source.byGarm}, snapshot, claims, now)
	expired := ciArtifactTick{wall: now.wall.Add(ciAttemptLifetime), monotonic: now.monotonic.Add(ciAttemptLifetime)}
	assertRejected(ctx, source, snapshot, claims, expired)
	before := ciArtifactTick{wall: now.wall.Add(-time.Nanosecond), monotonic: now.monotonic.Add(-time.Nanosecond)}
	assertRejected(ctx, source, snapshot, claims, before)
	changed := claims
	changed.checkRunID = 7 // Present only in the caller-mutable projection.
	assertRejected(ctx, source, snapshot, changed, now)
	snapshot.workflowJobSeal = nil
	assertRejected(ctx, source, snapshot, claims, now)
}
