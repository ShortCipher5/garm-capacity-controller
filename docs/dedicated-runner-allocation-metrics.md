# Dedicated runner allocation use during an authenticated job

This is an advisory display input for estimating runner sizes. Call it
**Dedicated runner allocation during job (includes runner overhead)**, not
job-only CPU, process-tree CPU, or capacity headroom. It describes the CPU
counter and current RAM gauge of the entire protected guest cgroup, including
PID1, the listener and the worker. CPU peak is the highest observed interval
average, RAM peak the highest sampled value, and RAM mean a time-weighted
estimate over covered samples. This contract releases no disk or autoscaler
permission and supplies no fallback record to the existing exact-job publisher.

## Required producer observations (not wired by this reducer)

1. Keep the authenticated original managed GARM row/JIT numeric registration,
   exact protected manifest and successful guarded CREATE/BOOTSTRAP/START.
   The original registration must be single-use. GitHub's documented
   [ephemeral runner contract](https://docs.github.com/en/actions/reference/runners/self-hosted-runners#ephemeral-runners-for-autoscaling)
   and the verified protected image/one-shot launch are both prerequisites.
   The former is a service contract, not proof of the physical worker.
2. Acquire and retain the immutable allocation and cgroup identity before
   sampling. On the original owner, read and corroborate the root-only launch
   intent in #508; it supplies launch intent, not an executable or job event.
   That short-lived corroboration is live-only and is invalidated by exact
   completion. It cannot simply be reopened on a later replacement. Add a
   bounded owner-held capture provenance record for those same identities
   before ending capture; seal without an id-by-name fallback. Hold/recheck
   the original scope/boot/process/cgroup throughout capture and authenticate
   the handoff to the ledger on the existing trust path. A lost owner, reboot,
   replacement, unknown final cgroup state or incomplete handoff means no
   publishable sample set.
3. Independently authenticate #500 exact GitHub source/repository/workflow/run/
   attempt/job and numeric runner assignment, then reconcile the completed
   interval against the same original registration and retained capture. Do
   not backdate custody to a GitHub timestamp. Refuse ambiguous clocks or
   any capture that cannot be compared to the authenticated time interval.
4. Take only observations whose full read brackets are inside the completed
   job window. Refuse truncation, timestamp reversal/overlap, cgroup changes,
   cadence loss beyond the bound, and cumulative CPU regression, even across a
   missing counter. Keep read bracket uncertainty and missing edge coverage.
   Use observed zero only when a sample positively measured zero. Do not
   extend partial measurements or use them as automatic scaling inputs.
5. Before any consumer publishes, review the distinct UI/record semantics and
   exercise an installed build against a disposable real GitHub job on the
   approved bounded capsule. Include same-name replacement, rapid teardown,
   restart/clock/counter loss, and jobs sharing a pool but not a guest. Verify
   that background allocations are not included and unavailable cases publish
   nothing. The reducer alone grants no publisher capability.

### Two-phase retention boundary

Keep #508's existing short live-read expiry unchanged. In phase one the
owner can advance only `unobserved -> captured -> sealed` against the
original permit, exact JIT/manifest, new resource, boot ID, process epoch,
held cgroup and the original owner instance. These identities are bound from
the real observations, not accepted as redeclared strings. Seal once at
the last verified capture before original-owner teardown. A conflict,
replacement, teardown before seal, owner restart or loss of custody before
seal instead advances to revoked/unavailable, never back to captured.

In phase two an authenticated controller joins that bounded sealed owner
witness to fresh exact completion and consumes it for that same original
identity. The active launch receipt is not extended, revived, or read after
job completion. A stale/conflicting completion, wrong resource/evidence
epoch or consumed witness cannot create a second result. Qualified clocks
must bound backend timestamp granularity and clock offset; if a boundary is
uncertain, select only the safely interior read brackets and report partial
coverage. This state machine is a handoff design, not a live activated route.
The reducer checks the independently supplied original incarnation digest on
both sides but cannot mint or authenticate the sealed witness.

## Separate worker-only metric design

Stock
[synchronous hooks](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/run-scripts)
run as the same account as the job. The stock
[listener monitor transport](https://github.com/actions/runner/blob/main/src/Runner.Common/JobNotification.cs)
also carries a job credential and an internal GUID, not an authenticated
worker acceptance for an exact REST job ID. Do not enable it or consume its
tokens. Process name, spawn observation, unauthenticated log, webhook, and
GitHub completion each leave the process/assignment link unproven.
[Container hooks](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/customize-containers)
cover configured container jobs/steps, not all jobs or the Worker lifecycle.

If worker-only metrics are needed, use a separately qualified pinned local
Worker build or equivalent supported trusted producer. Emit only nonsecret
acceptance metadata at the point the trusted Worker accepts/validates the
job message, with a protected process-authenticated channel outside workflow
authority. Bind its numeric job identity to the same authenticated GitHub
source rather than treating a private job GUID as the REST ID. The owner must
put actual job descendants and container workloads in an isolated subtree
before execution, track that exact epoch through cancellation/exit and reject
loss, re-entry or missing coverage. This is not required to label bounded
whole-allocation measurements accurately, and no such Worker boundary is
implemented here.
