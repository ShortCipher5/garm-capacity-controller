# Read exact workflow measurements from independent local sources

The installed Linux **full gateway** can connect directly to two qualified local
evidence owners; it does not need a custom gateway binary, an upload endpoint,
or access to either owner's private signing key. This is the consumer contract,
**not a collector or an implementation of the producer in #395**. Stock GARM,
a named Incus read, a display-only attachment and GitHub timing are not these
two sources. Without a qualified source keep this setting absent: timing still
works and there is no measured usage. Never run a signer which accepts unsigned
operator files, customer job output or browser-supplied assertions as proof.

## Deployment

1. Enroll the exact GitHub source, repository and workflow with the existing
   reviewed retained-history configuration; enable the three existing full
   gateway opt-ins for timing, retained history and workflow resources.
2. Only when independently qualified providers are available, add
   `ci_health.workflow_evidence` to the gateway's protected JSON configuration:

   ```json
   {
     "repository_id": 123,
     "workflow_id": 456,
     "metadata": {
       "socket": "/run/garm-ci-metadata/read.sock",
       "peer_uid": 51001,
       "ed25519_public_key": "<metadata owner's 64 lowercase hex digits>"
     },
     "capture": {
       "socket": "/run/garm-ci-capture/read.sock",
       "peer_uid": 51002,
       "ed25519_public_key": "<capture owner's distinct 64 lowercase hex digits>"
     }
   }
   ```

   The numbers and paths above are examples. Use a different dedicated
   non-root Linux identity, protected socket and independently provisioned
   Ed25519 key for each owner. Neither may use the gateway's UID. Permit the
   gateway service to connect using filesystem/socket ACLs, not a shared UID or
   shared signing secrets. Configure the producers to authenticate the gateway
   peer and restrict this read to the enrolled scope. Never expose either
   socket to jobs. Restart with the reviewed config to change a pin; do not
   copy keys or retained samples into the gateway config.
3. After a positive retained timing commit, inspect **Runner sizing
   (advisory)** on the existing authenticated gateway dashboard. An unavailable
   source affects metrics, not intake or the timing view. Browser reads do not
   trigger a collector. Stop or revoke either source to withdraw measurements.
   Nothing in this feature changes pool size, sends alerts, or issues writes.

## Interoperability and what is actually attested

The normative Linux Go schema is `internal/workflowevidence`: `Request`,
`Metadata`, `Capture`, `Reply`, `SigningMessage`, `ReadFrame` and
`WriteFrame`. The gateway connects only to local filesystem Unix stream
sockets. Before disclosing even the enrolled workflow ID it checks
`SO_PEERCRED` against each pinned UID.

- Each stream receives one 4-byte unsigned big-endian length followed by
  compact JSON. The request names protocol `garm/workflow-evidence/v1`, role
  (`metadata` or `capture`), fresh random 32-byte lowercase-hex nonce, exact
  committed scope/cursor and evaluation time. Reply once with the Go canonical
  JSON `Reply`, embedding the role body as JSON and the binary signature as
  standard base64. Use the normative Go encoder (including struct-field order,
  number representation and omission rules); noncanonical, extra or duplicate
  fields are rejected. The signature is ordinary Ed25519 over the 32 bytes
  `SHA256(version || NUL || canonical_request_JSON || NUL || exact_body_JSON)`.
  Switching role, nonce, workflow generation, evaluation time or body
  invalidates the signature.
- Metadata is a **current read of a whole reviewed retained cohort**, not a
  list of successful jobs. It binds exact numeric job → the actual definition
  digest and stable YAML job key, matrix identity, installed profile/revision
  and limits, risk and enumeration coverage. For each measured job it also
  supplies the separately observed GitHub numeric assignment, authenticated
  GARM row and enrolled mapping. Use the coverage enum honestly: absence from
  a recent or truncated page does not prove complete enumeration.
- Capture returns only genuinely retained **qualified exclusive** execution
  windows. Every job carries its original immutable allocation, positive
  opening/closing bindings, independent whole-interval exclusive assignment,
  original acceptance time, and CPU/RAM points each bound to the immutable
  process epoch. If proof for a job is missing, omit that capture; do not
  reconstruct evidence from names, wall-clock coincidence, host totals or
  runner limits. The gateway checks the two signers' evidence against each
  other, re-runs the existing job verifier at the original acceptance time and
  checks it against separately retained timing. Overlapping exclusive jobs
  for the same immutable Incus instance or authenticated GARM row, or another
  independently observed job on the same GitHub registration, invalidate the
  batch across job, matrix and profile cohorts. Signing an unverified
  measurement is **not** source qualification. v1 does not authorize disk.
- Bounds: one exact configured workflow scope, 256 jobs, 120 points per job,
  4 MiB per frame, two-second total source wait. Exceeding limits or
  contradictory evidence rejects the batch. Short or incomplete retained
  cohorts can show individually measured values without inventing baselines.
- Keep both accepted streams open without sending further data while the
  particular read remains authorized. Close immediately on enrollment,
  source-generation, record or metadata revocation. EOF, any extra byte,
  failure or gateway shutdown revokes the result. Each lease also expires
  within five minutes, or earlier on timing expiry/replacement. Every fresh
  cycle re-reads; a lost capture cannot be refreshed from an old signed reply.

The hosted `reviewed-workflow-consumer` check proves the installed positive
path using two synthetic signers under distinct Linux UIDs, a retained
GitHub-timing fixture, the service's real TLS startup, and the authenticated
owner endpoint. It is not evidence that any production host currently has a
qualified allocation, exclusive capture or metadata authority.

### Which GitHub metadata is independently observable?

Using the existing Actions-read enrollment, the optional Go source method
`ReadCIAttemptDefinitionInputs` reads the **numeric attempt**, its consecutive
**attempt-specific** jobs pages twice, and the same numeric attempt again. It accepts
up to 64 resolved reusable references and 256 jobs, rejects changed metadata,
unstable totals, changed job membership or check links, repeated job/check IDs,
and links outside the fixed API repo,
and never follows a returned URL. Absent reference lists are unknown, not
empty; an absent check-run link leaves that job's check-run ID unknown.
The optional `@selector` in the reported workflow path is just a locator.
Unlike ordinary timing, this evidence read requires explicit matching job
`run_id` and `run_attempt`; it does not infer either from the request URL.
Unsupported path/ref spellings and malformed observations yield no result.
Source methods do not run on every dashboard read or change existing timing.

The workflow path is a locator, not a commit. Each referenced SHA identifies a
revision of a *called repository*; the list describes the run attempt, **not
which job executed which reusable workflow**. A job's numeric check-run link
is an independent join key. Neither that link, equality of two numeric IDs,
a displayed matrix name, nor a run's head SHA proves a per-job workflow file,
matrix, runner profile or exclusive resource usage. Do not sign or publish a
workflow measurement from this partial evidence alone. See the documented
[attempt endpoint](https://docs.github.com/en/rest/actions/workflow-runs#get-a-workflow-run-attempt)
and [attempt jobs endpoint](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt).

A valid attempt can finish before GitHub creates any jobs. For example, the
[first attempt of upstream GARM run 45721148350](https://github.com/cloudbase/garm/actions/runs/45721148350/attempts/1)
returned `action_required` and an empty exact jobs list under API version
`2026-03-10`; its separate successful attempt 2 returned three jobs. Preserve
the first attempt's recorded outcome. Do not create a placeholder execution
with zero resource use, copy jobs from the retry, or treat an empty job list
as proof of measurement coverage. This example does not qualify a selective
rerun after a change to a reusable workflow reference.

The internal job-to-definition join accepts only a verified claims projection
and the exact-attempt read. It matches repository ID, run ID, attempt and
check-run ID before returning the signed workflow file path and commit. A
reusable workflow also needs an unambiguous resolved reference in that attempt;
an absent or partial reusable claim is not reusable evidence. This pure join
does not validate a token, fetch any file, enroll a repository, or publish
measurements. Production still needs a trusted issuer/audience and enrollment
check, replay protection, approved immutable file reads, and live proof.

A real pull request can have different source and execution commits. In
[run 46320030434](https://github.com/ShortCipher5/garm-capacity-controller/actions/runs/46320030434)
REST reported PR head `6be9746`, but checkout used merge commit `c5caf48`.
The actual OIDC token was not inspected. Keep both facts separate from the
signed workflow file commit defined by the
[GitHub OIDC claim reference](https://docs.github.com/en/actions/reference/security/oidc#custom-claims-provided-by-github).
