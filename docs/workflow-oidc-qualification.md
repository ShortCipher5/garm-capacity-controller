# GitHub.com workflow OIDC qualification

This is a qualification checklist for the optional workflow metadata source,
not deployment instructions or permission to enable it. The offline contract
test does not activate an ingress, create an enrollment, request a live ID
token, or authorize measurement, sizing, scaling or report publication.

## One-command offline rehearsal

On Linux, run `go test -race ./internal/demandrepair -run '^TestCIWorkflowEvidenceOfflineRehearsal$'`.
This binds only ephemeral loopback fixture listeners. It submits a locally
signed reusable-workflow assertion through the actual private mTLS runtime
to an owner-private temporary SQLite store, checks that an exact retry
does not add records, and reads both file hashes using an independently
collected exact-attempt seal. Revocation invalidates both the outstanding
view and submission before further upstream reads; the private audit row
survives shutdown and reopening. It never mints a GitHub token, changes
permissions or mounts a production route.

## Offline checks

Run `go test ./internal/demandrepair -run TestCIWorkflowOIDCAcceptanceGitHubShapeAndRerun`.
The test signs local fixtures with an ephemeral RSA key. It combines GitHub's
documented JOSE/claim shapes with independent exact-attempt projections.
It covers the legacy and immutable subject forms, exact percent-encoded
environment subjects, string identity fields and both check-run ID
representations. It also checks that an event SHA is not used as the
caller workflow SHA. The fixture models a reusable workflow branch advancing
from A to B: an original run and selected job rerun stay on A; rerunning all
jobs resolves B. It rejects prior-attempt jobs, unexpected commits,
ambiguous references and missing job or reusable evidence.

Primary references:
- [GitHub's issuer metadata and supported claims](https://token.actions.githubusercontent.com/.well-known/openid-configuration)
- [GitHub OIDC claims and immutable subjects](https://docs.github.com/en/actions/reference/security/oidc)
- [GitHub OIDC example for reusable workflows](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows)
- [GitHub's reusable workflow rerun rules](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#behavior-of-reusable-workflows-when-re-running-jobs)
- [GitHub job context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context)

## Disposable live acceptance (separate approval required)

The public examples and discovery document do not establish which claims the
provider actually emits together for each job, their exact types, or which
reusable references the REST API supplies on a selective rerun. Do this once
in disposable GitHub.com repositories before declaring the live flow
supported. Do not change existing repositories, production permissions,
runners, autoscaling, or dashboards for this qualification.

1. Use a trusted manually dispatched caller and a separately enrolled reusable
   workflow repository with a dedicated mutable qualification branch. Include
   one direct caller job and two independent reusable-workflow jobs: one
   selected for rerun and one sibling that completes and is not rerun.
   Enable `id-token: write` only on the disposable jobs that need to obtain a
   token. Use a unique qualification-only audience, no production credentials,
   and a separate bounded Actions-read and Contents-read enrollment. Do not
   use a job-accessible token debugger or print JWTs. Verify the short-lived
   token in memory in the authorized test; record only pass/fail, the job
   identity join, supported claim names/types, and workflow locators
   and hashes from the disposable repositories.
2. At reusable commit A, start attempt 1 and record the request outcomes.
   For each applicable job cross-check signed `check_run_id` against both
   the independently observed exact jobs-page `check_run_url` and the job
   context value. Read the exact attempt twice around jobs pagination and
   verify the signed workflow ref/SHA pairs agree with that attempt's path
   and resolved reusable reference. Check that immutable file bytes fetched
   by those exact revisions match the expected SHA-256 digests.
   For the direct job, record whether the reusable claim pair is absent or
   points to the caller itself. The current join only accepts the absent-pair
   direct shape. If a direct job emits a self locator, keep that case disabled
   until reviewed and supported with independent evidence.
3. Move only the reusable qualification branch to B. Rerun just the selected
   job. Check that attempt 2 has its own exact check-run link and uses A,
   that the sibling is not admitted to attempt 2, and that the API's exact
   attempt reference really resolves A. Then rerun all jobs and prove the
   selected job in attempt 3 resolves B. Confirm caller identity remains
   bound to the signed caller workflow, not an event checkout SHA.
4. If a token shape, subject, exact numeric link, resolved ref, pin, blob
   digest, or read freshness cannot be positively confirmed, leave that path
   unsupported. Do not fall back to ref tips, names, a previous attempt, the
   event SHA, or caller-only evidence for a called job. Keep production
   ingestion off until positive results and separate rollout approval.
   Remove the temporary workflow, enrollment and other disposable resources
   on completion. Keep no tokens, key material or workflow log data.

This qualifies GitHub workflow-file identity only, not the logical YAML job
key, matrix values, runner assignment, capture quality, or production
configuration.
