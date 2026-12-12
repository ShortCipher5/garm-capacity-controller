# Exact queued-job recovery observer

This is a read-only acceptance observer, not an end-to-end recovery driver. It
does not dispatch a workflow, add a runner, modify a repository, release a
charge, or infer retirement from GitHub job state. It uses two bounded GETs
to GitHub's run-attempt and attempt jobs APIs. Redirects and outbound proxies
are disabled. No secret, private API response, or raw identity is printed.

## Required trusted evidence

- A separately approved dedicated fixture repository and reviewed fixture
  workflow commit. Record the repository owner/name **and numeric ID**, run ID,
  attempt number, and originally blocked numeric job ID.
- Before observing queue blockage or retirement, document the independent trial
  declaration and observation window (1–300 seconds). Bind the original
  queued observation to the exact waiting job and the negatively admitted
  reservation. Preserve trustworthy timestamps. The observer checks ordering;
  it cannot independently prove when the declaration was written.
- Obtain an authenticated, independently qualified receipt that the identified
  prior reservation retired and eligible headroom for the waiting job was
  restored in the same resource/budget scope. Review its byte digest separately.
  Scope and distinct reservation digests must be independently reconciled.
  Independently bind the replacement allocation to its exact numeric GitHub
  runner registration before reviewing the receipt. Do not derive the expected
  registration solely from the same job response the observer checks, and do not
  accept a display name as registration identity.
  An arbitrary JSON fixture, timestamp or stock-model simulation is **not** a
  qualified receipt. This repository currently does not produce the necessary
  qualification evidence for actual stock GARM. Do not enable a required live
  check or claim an actual pass until there is an approved producer and scope.

A trusted orchestrator assembles the reviewed policy **outside the untrusted
checkout** with the following exact keys:

- `schema`: `recovery-policy-v1`
- `reviewed_sha`: exact reviewed controller commit (40 lowercase hex)
- `repo`: exact allowlisted GitHub owner/repository
- `repo_id`, `run_id`, `attempt`, `job_id`: positive JSON integers
- `expected_runner_id`: exact independently reviewed numeric replacement registration
- `run_head_sha`: reviewed fixture workflow commit (40 lowercase hex)
- `scope_digest`: reviewed shared-capacity scope (64 lowercase hex)
- `receipt_sha256`: exact reviewed receipt bytes (64 lowercase hex)
- `declared_at`: predeclared UTC timestamp with `Z` suffix
- `window_seconds`: predeclared positive integer (maximum 300)

The reviewed receipt uses these exact keys:

- `schema`: `capacity-retirement-observation-v1`
- `repo_id`, `run_id`, `attempt`, `job_id`, `scope_digest`, `expected_runner_id`: exact policy bindings
- `blocked_reservation_digest`, `retired_reservation_digest`: distinct 64-character lowercase hex
- `queued_at`, `released_at`: UTC timestamps with `Z` suffix

Policy provenance and receipt authenticity are prerequisites, not established
by a matching digest from the same untrusted producer. Never let a dispatch
caller supply arbitrary JSON paths, scope, or digests as workflow inputs
in lieu of independent review or a protected workflow environment.

## Invocation once qualified

Run only on a GitHub-hosted runner from a manually dispatched trusted protected
ref with the implementation checked out at the exact reviewed revision.
The job should use a protected environment with restricted refs/reviewers,
checkout the trusted triggering SHA with credential persistence disabled, and
receive an Actions read-only token restricted to the dedicated test repository.
Never include dispatch, repository Administration, or runner-registration
write access in the observation job's token.

```sh
timeout 30s python3 -B deploy/runtime/trusted-job-recovery/verify.py \
  --policy "$REVIEWED_POLICY" --receipt "$REVIEWED_RETIREMENT_RECEIPT"
```

Supply the scoped token only as `GARM_RECOVERY_ACTIONS_READ_TOKEN` in that step.
Do not expose it to fork PRs, arbitrary-ref checkouts, or setup/build steps.
The launcher should not run from a public PR, and this contribution deliberately
does not enable a secret-bearing workflow without approved evidence sources.

A pass means the exact original fixture job started on the independently
reviewed replacement runner registration **strictly after** the reviewed
release time and inside the declared window. A different runner ID is rejected,
even when the display name matches. No inference from a different started job
or from a vacant slot. Ambiguous same-second order is a block. The observer
accepts an in-progress job with observed start, so a pass does not establish
job completion or completed-lifecycle acceptance. It is not a production claim
or an assertion that unrelated jobs are safe to proceed.

No-secret component tests can run in ordinary GitHub Actions:

```sh
python3 -B -m unittest discover -s deploy/runtime/trusted-job-recovery -p 'test_*.py' -v
```

## Offline comparison: did both competing repositories actually finish?

The original observer accepts a waiting job that has merely started. Use
`check_turnover.py` as a separate, credential-free check when judging the
*completed two-repository* P0.4 scenario. It reads two bounded local files and
does not query GitHub, mutate a ledger, operate an instance, or approve rollout.

Prepare one `two-repository-turnover-v1` JSON object with exactly these fields:

- `schema`, `waiting_policy` (the existing, independently reviewed policy above),
  and `retiring_binding`. The latter has `repo`, `repo_id`, `run_id`, `attempt`,
  `job_id`, `run_head_sha`, `expected_runner_id`, `scope_digest`, and
  `retired_reservation_digest`. Obtain the original job/runner-to-reservation
  binding from the independently reviewed provider/GARM evidence, **not** by
  copying the GitHub response. It must name the very reservation in the
  separate waiting-job receipt. The two registrations and repositories differ.
- `waiting_initial`, `retiring_final` and `waiting_final`. Each is a snapshot
  with exactly `observed_at` (UTC), `run` (response from the exact attempt GET)
  and `attempt_jobs` (complete, unpaginated attempt jobs GET as above). Collect
  `waiting_initial` while the second job is still queued and unassigned; do not
  reconstruct it from its final record. Capture both final records only after
  their jobs complete. Independently preserve capture times and provenance.
  Use integer IDs without precision loss. The full bundle is limited to 2 MiB.
  Private observations need not be uploaded or published.

For this trial, queue/blockage must occur while the retiring job is executing.
Its successful completion precedes independently verified release. The
original blocked job must then start strictly after release, within its declared
window, on the identified replacement registration, and finish successfully.
Ambiguous ordering is not a pass. Review and hash the final bundle independently
of the machine making the captures; a post-run digest does not prove a trial
was declared before the run. Supply the separately pinned v1 receipt unchanged:

```sh
python3 -B deploy/runtime/trusted-job-recovery/check_turnover.py \
  --bundle "$REVIEWED_CAPTURE" --receipt "$REVIEWED_RETIREMENT_RECEIPT" \
  --reviewed-bundle-sha256 "$INDEPENDENT_CAPTURE_DIGEST"
```

An exit of zero means the *supplied records are consistent*, not that their
producers are genuine, that the cap was independently enforced, or that a
charge was safe to release. Record ledger conservation, lost-ACK/restart
fencing, Incus teardown and installed artifact provenance separately. Never
use this check as a write-enable or production gate by itself.


### Offline fixed-pool cap-one canary

This is a different check from the shared-slot turnover check above. It checks
one repository, one reviewed workflow with one job per run, two distinct runs,
and an observed contention interval. It does not run the jobs or authorize
their dispatch. Use it only after separate approval of the exact isolated stock
GARM v0.2.2 provider and dedicated Incus v7.0.2 project/operator scope. One
reviewed unique `garm-cap-one-...` job label with `self-hosted` is required.
The reviewed inputs are not automatically approved by hashing them.

First check the independently reviewed sanitized v2/v4 project-plan capture:

    capacity-incus-project-plan --fixed-cap-one "$approved_capture_sha256" < "$project_capture"

Only the exact cap-one declaration with one planned pool/profile, equal
project/profile CPU and RAM envelopes and reported zero allocated count/CPU/RAM
passes. The v4 profile does not assess disk. The project-state body has no
identity, and the capture is not proof that this is the installed effective
profile or runtime source. Separately check the actual route/profile/owner and
physical storage headroom before any separately authorized work.

The closed `isolated-fixed-cap-one-trace/v1` object contains the independently
reviewed scope and capture digests, exact stock and Incus versions, exact
workflow ID and test label, review opening/expiry UTC (at most ten minutes),
active and queued job identities, active-before/queued/active-after exact
attempt snapshots with GitHub run creation timestamps inside the reviewed
window and not later than their respective observations, and an in-bracket
same-scope project sample with exactly one reported allocation correlated to
the active registration. See the synthetic
fixture in `test_cap_one.py` for exact fields. The pair of active observations
brackets both samples within 20 seconds. A stale or noncontemporaneous capture
fails, as do wrong scope, missing counts, different labels or B already assigned.

Run promptly within the reviewed window, passing digests saved independently:

    python3 check_cap_one.py --bundle "$trace" \
      --reviewed-bundle-sha256 "$approved_trace_sha256" \
      --reviewed-capture-sha256 "$approved_capture_sha256"

The command only checks local evidence consistency. It cannot prove simultaneous
reads or an independent producer, infer capacity from a queued job, assert
exclusive custody, dispense release credit or prove rollout. Do not retry a
failed live observation or remove charges to make this result pass.

### Collect exact paired job observations

After separate site authorization, a reviewer can use the inert
`garm-stock-pair.yml.template` in two private disposable non-fork repositories
named `garm-qual-…`. Review and enable the exact workflow bytes as
`.github/workflows/garm-stock-pair.yml` and pin the lightweight
`garm-qual-reviewed` tag to each reviewed source commit. Approve the numeric
workflows, pool labels and runner eligibility independently. Keep an
independent record of run IDs and tag commits. The operator controls each
dispatch. An uncertain response requires locating the original run before
continuing. Reusing a case and slot makes the observation ambiguous.

Use a unique 32-character lowercase hexadecimal case ID for the pair.
Collect B during contention and collect both original completions. Supply a
scoped read credential through `GARM_RECOVERY_ACTIONS_READ_TOKEN` in the
authorized observer environment with metadata, contents and Actions read
access. Run from this directory with a private output directory.

```sh
python3 collect_pair.py --repo "$REPO_B" --sha "$SHA_B" --case "$CASE" --slot b --run-id "$RUN_B" --phase queued --output waiting_initial.json
python3 collect_pair.py --repo "$REPO_A" --sha "$SHA_A" --case "$CASE" --slot a --run-id "$RUN_A" --phase completed --output retiring_final.json
python3 collect_pair.py --repo "$REPO_B" --sha "$SHA_B" --case "$CASE" --slot b --run-id "$RUN_B" --phase completed --output waiting_final.json
```

The collector uses bounded reads and refuses redirects, pagination, reruns,
duplicate cases, unexpected revisions and existing output files. Preserve
uncertain files for inspection. Place each JSON object under its filename
stem in the turnover bundle described above. Run `check_turnover.py` with
the original reviewed receipt and bundle digest and add `--pair-case "$CASE"`.
The reviewer must independently authenticate the inputs and correlate the
physical receipts. The installed A/B/A trial also requires the third job,
fresh inventory, failure injections and the independently signed evidence
in the [DIR procedure](../../../qualification/guardeddir/README.md).
