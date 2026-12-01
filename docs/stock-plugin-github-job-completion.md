# Exact GitHub job completion for stock retirement

`CIHealthSource.ReadExactJobCompletion` is a read-only observation, not release evidence. It verifies the enrolled repository ID, workflow ID, run ID and run attempt with the exact-attempt endpoint, then checks that the job appears exactly once in the [documented jobs collection for that particular run attempt](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt). It compares that row to the exact job endpoint for job ID, run ID, positive numeric runner ID, exact runner name, status, conclusion and timestamps. All requests use the same configured TLS and credential resolver and immutable source/repository enrollment. The expected runner tuple must ultimately be taken from an independently verified registration for the precise original guest; a caller-provided expectation is not itself a registration proof.

A positive receipt reports one completed job, including its conclusion and timing. It can be read only through the same concrete source and expires 30 seconds from the first response. An active job, denied or unavailable query, missing or duplicate member, incomplete or conflicting pagination, mismatched identity/times, and ambiguous identity data all fail closed. Some documented job objects omit `run_attempt`; this read can accept omission solely because exact collection membership establishes the attempt. An explicit conflicting attempt or a null/aliased direct attempt is rejected. It never guesses from a default/latest run or substitutes timing telemetry. Qualify the response shape against the intended GitHub service before operational integration.

Neither an Actions completion nor the value of its conclusion establishes that this was the runner's last accepted job, that local job cleanup finished, or that later dispatches, reconnects, retries or old writers are fenced. Stock retirement still needs a trusted original registration/guest binding and independent assignment-closure, post-job, teardown and storage evidence. This receipt grants no STOP, DELETE or slot-release authority, and this change registers none.

## Guarded native observer hookup

When `job_observer` and the guarded native stock provider are configured
together, set `job_observer.exact_repository_ids` to the independently reviewed
numeric GitHub repository IDs keyed by the existing GARM repository IDs. The
mapping must cover every observer repository. Missing or duplicate IDs, unknown
keys, mismatched repository identity and invalid source data do not fall back
to the legacy direct lookup. A non-native legacy observer may continue to omit
this setting for its existing diagnostics.

The observer reads the original runner ID/name from immutable
`NativeRunnerBindings`, not from a job's display name or current GARM status.
Discovery identifies candidate job IDs only. If the direct read omits the run
attempt, the observer checks the exact attempt collections through the
repository's reported attempt bound (at most eight). If a required attempt
or page is missing, the job appears more than once, IDs conflict, or the
time budget expires, no terminal observation or root record is added. A
previously recorded job completion does not replace an exact recheck in the
guarded mode before recording a new root-journal correlation. Existing root
records stay historical.

The result feeds the existing append-only native job history, with the existing
owner journal and charge holds unchanged. The observer is not a release
producer. Exact completion does not prove the last accepted assignment or that
the old writer or listener can never restart.
