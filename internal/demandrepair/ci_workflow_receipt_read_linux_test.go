package demandrepair

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestCIWorkflowDefinitionReceiptView(t *testing.T) {
	for _, mode := range []string{"direct", "reusable", "legacy v1", "wrong job", "wrong check", "unknown check", "wrong source", "shadow source instance", "changed workflow", "wrong path", "not minted", "expired attempt", "expired receipt", "missing reusable proof", "ambiguous reusable proof", "removed caller pin", "removed reusable pin", "changed owner", "changed audience", "changed subject", "revoked during lookup"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			now := time.Now()
			observationTime := now.Add(-time.Second)
			jwt, r := ciReceiptFixture(now, 301, 401, "one")
			a := r.Job.Attempt
			callerRepo := CIRepository{Repository{GarmID: "authority", Host: "github.com", Owner: "Org", Name: "Repo"}, a.RepositoryID}
			e := ciOIDCEnrollment{Repo: callerRepo, OwnerID: 81, Audience: "garm:metadata", Subject: "repo:Org/Repo:ref:refs/heads/main"}
			gate := new(ciMetadataEnrollment)
			cfg := ciMetadataEnrollmentConfig{SourceID: a.Source, WorkflowID: a.WorkflowID, OIDC: e,
				Files: []ciWorkflowFilePin{{Repository: callerRepo, Path: r.Caller.Locator.path, Commit: r.Caller.Locator.commit}}}
			reusable := mode == "reusable" || mode == "missing reusable proof" || mode == "ambiguous reusable proof" || mode == "removed reusable pin"
			var refs []CIReferencedWorkflow
			if reusable {
				lib := CIRepository{Repository{GarmID: "lib", Host: "github.com", Owner: "Org", Name: "Lib"}, 97}
				file := ciWorkflowReceiptFile{lib.GitHubID, ciWorkflowLocator{"Org/Lib", ".github/workflows/lib.yaml", strings.Repeat("4", 40)}, sha256.Sum256([]byte("library digest"))}
				cfg.Files = append(cfg.Files, ciWorkflowFilePin{Repository: lib, Path: file.Locator.path, Commit: file.Locator.commit})
				r.Reusable = &file
				jwt.claims.jobWorkflowSHA = file.Locator.commit
				jwt.claims.jobWorkflowRef = "Org/Lib/.github/workflows/lib.yaml@refs/heads/main"
				refs = []CIReferencedWorkflow{{Path: jwt.claims.jobWorkflowRef, SHA: jwt.claims.jobWorkflowSHA}}
			}
			if mode != "legacy v1" {
				r.EnrollmentBinding = ciMetadataEnrollmentBinding(a.Source, a.WorkflowID, e)
			}
			path := ciReceiptTestPath(t)
			store, err := initializeCIMetadataReceiptStore(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			accepted := now
			if mode == "expired receipt" {
				accepted = now.Add(-ciMetadataRetention)
				jwt.expires = accepted.Add(time.Minute)
			}
			if inserted, err := store.testCommit(ctx, accepted, jwt, r); !inserted || err != nil {
				t.Fatalf("fixture didn't persist: %t %v", inserted, err)
			}
			lineage := store.lineage
			if err := store.close(); err != nil {
				t.Fatal(err)
			}
			store, err = openCIMetadataReceiptStore(ctx, path, lineage)
			if err != nil {
				t.Fatal(err)
			}
			defer store.close()
			if mode == "legacy v1" {
				// Backward read for private audit, but never mint a trusted view.
				legacy, err := store.lookup(ctx, now.UTC(), r.Job)
				if err != nil || legacy.EnrollmentBinding != "" {
					t.Fatalf("legacy reading changed %v %q", err, legacy.EnrollmentBinding)
				}
				replay := r
				replay.EnrollmentBinding = ciMetadataEnrollmentBinding(a.Source, a.WorkflowID, e)
				if inserted, err := store.testCommit(ctx, now.UTC(), jwt, replay); inserted || err != ErrObservation {
					t.Fatal("legacy row was silently upgraded")
				}
			}
			src := &CIHealthSource{client: &GitHubClient{base: ciDefinitionGitHubAPI}, id: a.Source, byGarm: map[string]CIRepository{callerRepo.GarmID: callerRepo}}
			minted := CIAttempt{source: src, repository: callerRepo, run: CIRun{WorkflowID: a.WorkflowID, RunID: a.RunID, Attempt: a.Attempt}, at: observationTime.UTC(), minted: observationTime}
			snapshot := CIAttemptDefinitionInputs{workflowJobSeal: &ciWorkflowDefinitionSeal{
				attempt: minted, observed: ciArtifactTick{observationTime.UTC(), observationTime},
				path: r.Caller.Locator.path + "@refs/heads/main", refsReported: true, refs: refs, jobs: []CIJobCheckLink{{r.Job.JobID, r.CheckRunID}},
			}}
			requested := r.Job
			switch mode {
			case "wrong job":
				requested.JobID++
			case "wrong check":
				snapshot.workflowJobSeal.jobs[0].CheckRunID++
			case "unknown check":
				snapshot.workflowJobSeal.jobs[0].CheckRunID = 0
			case "wrong source":
				requested.Attempt.Source = strings.Repeat("4", 64)
			case "shadow source instance":
				snapshot.workflowJobSeal.attempt.source = &CIHealthSource{
					client: &GitHubClient{base: ciDefinitionGitHubAPI, ref: "unapproved-trust"},
					id:     src.id, byGarm: src.byGarm,
				}
			case "changed workflow":
				cfg.WorkflowID++
			case "wrong path":
				snapshot.workflowJobSeal.path = ".github/workflows/other.yml"
			case "not minted":
				snapshot.workflowJobSeal = nil
			case "expired attempt":
				old := now.Add(-ciAttemptLifetime)
				snapshot.workflowJobSeal.attempt.at = old.UTC()
				snapshot.workflowJobSeal.attempt.minted = old
			case "missing reusable proof":
				snapshot.workflowJobSeal.refsReported = false
			case "ambiguous reusable proof":
				snapshot.workflowJobSeal.refs = append(refs, CIReferencedWorkflow{Path: "Org/Lib/.github/workflows/lib.yaml@refs/tags/v1", SHA: jwt.claims.jobWorkflowSHA})
			case "removed caller pin":
				cfg.Files[0].Commit = strings.Repeat("2", 40)
			case "removed reusable pin":
				cfg.Files = cfg.Files[:1]
			case "changed owner":
				cfg.OIDC.OwnerID++
			case "changed audience":
				cfg.OIDC.Audience = "different"
			case "changed subject":
				cfg.OIDC.Subject = "different"
			}
			if err := gate.replace(cfg); err != nil {
				t.Fatal(err)
			}
			clockCalls := 0
			clock := func() ciArtifactTick {
				clockCalls++
				if clockCalls == 2 && mode == "revoked during lookup" {
					gate.revoke()
				}
				return ciArtifactTick{now.UTC(), now}
			}
			reader, err := newCIWorkflowDefinitionReader(src, gate, store)
			if err != nil {
				t.Fatal(err)
			}
			view, err := reader.lookupVerifiedDefinitionAt(ctx, snapshot, requested, clock)
			if mode != "direct" && mode != "reusable" {
				if err != ErrObservation || view.unseal != nil {
					t.Fatalf("unexpected projection %v %v", view, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, ok := view.current(ctx)
			if !ok || got.Job != r.Job || got.CallerSHA256 != hex.EncodeToString(r.Caller.Digest[:]) ||
				(reusable && got.ReusableSHA256 != hex.EncodeToString(r.Reusable.Digest[:])) || (!reusable && got.ReusableSHA256 != "") {
				t.Fatalf("wrong projection %+v %t", got, ok)
			}
			expired := observationTime.Add(ciAttemptLifetime)
			if _, ok := view.unseal(ctx, ciArtifactTick{expired.UTC(), expired}); ok {
				t.Fatal("expired view survived")
			}
			if err := gate.replace(cfg); err != nil {
				t.Fatal(err)
			}
			if _, ok := view.current(ctx); ok {
				t.Fatal("replaced scope left prior view valid")
			}
		})
	}
}
