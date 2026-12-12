# CI Health evidence and job attribution

This matrix describes what the repository can report, not what is deployed or
qualified on a live host. The linked tests use disposable fixtures.
[CI Health timing and history](ci-health-timing.md) explains the existing
owner-only, opt-in view and retention limits.

| Evidence | Supported observation | Limits and fixture |
|---|---|---|
| GitHub Actions run, attempt, job and step timing | **Opt-in gateway feature.** Reads the existing authorized repository scope and binds exact repository, workflow, run, attempt and job IDs. Reports explicit source phases and conclusions, and elapsed times only where the necessary timestamps are observed. | Listings are bounded and non-atomic. A rerun's creation time is not its execution start. A missing queue transition, timestamp, row or conclusion stays unknown; missing or removed runs do not prove coverage or outcome. See the [scoped reader](../internal/demandrepair/ci_health.go), [pagination and identity tests](../internal/demandrepair/ci_health_test.go), and [gateway-to-owner fixture](../cmd/capacity-gateway/ci_health_runtime_fixture_test.go). |
| Assigned GitHub runner | **Scoped read primitive.** A positive, exact GitHub job receipt can report the assigned numeric registration ID, exact job/run/attempt, and an evidenced execution start or terminal result. The JIT comparison additionally requires an independently obtained matching registration observation. | A runner name, label or ID alone does not establish an Incus incarnation, stock pool placement or current authority. An unassigned or missing job gives no receipt. See the [lifecycle reader](../internal/demandrepair/job_lifecycle.go) and [exact scope and identity fixture](../internal/demandrepair/job_lifecycle_test.go). |
| Stock GARM queue and inventory | **Scoped read primitive.** A bounded stock snapshot can report queue demand, eligible pools, runner rows and supply in that observation. | An eligible pool is not a dispatch record. Stock snapshots do not reconstruct historical job-to-runner execution or prove a runner was deleted; an unmatched or missing row cannot free capacity. See the [stock demand bridge](stock-demand-allocation-bridge.md) and [supply-without-binding fixture](../internal/garmapi/demand_test.go). |
| Incus CPU and memory | **Scoped read primitive.** For an independently selected existing container on a pinned standalone Incus 7.0.2 daemon, the named state read can report cumulative CPU time, current memory and an optional cgroup-lifetime memory peak. | Bracketing checks detect visible drift, not every replacement or reset between GETs. Values can include non-CI work; the cgroup high-water mark is not a job-window peak. This read supplies no disk counters or measurements for the host, an external builder or another target. See [Incus runtime health](incus-runner-runtime-health.md) and its [pin, drift and counter fixtures](../internal/incusapi/runner_runtime_health_test.go). |
| Per-job resources and sizing | **Offline model only.** Exact job/runner identity, matching initial and closing bindings and separate execution evidence must cover the sampled job window. CPU averages and interval peaks, RAM gauges and time-weighted mean, and optional disk metrics describe only measured coverage. | The reducer refuses resets and wrong incarnations and never fills cadence gaps or missing fields. Disk requires its own independently bound samples. The sizing model also requires reviewed comparable history and risk evidence; it does not authorize changes. The advisory projection adds an explicit cohort eligibility policy (trusted workflow/job/matrix identity and installed profile or revision, never joining stale, conflicting-duplicate, foreign-scope, unverifiable or changed-profile candidates — conflicting duplicates resolve deterministically to the most recent observation, and out-of-scope or unverifiable identifiers are counted but never retained or displayed) and a deterministic advisory view with host budget context, warnings and reproducible policy/outcome versions; it is upward-only (smaller-profile advice is deferred until a verified current-workload source exists) and never applies a setting. See the [stock binding gate](../internal/cihealth/stock_job_resource_binding.go), [replacement and cutoff fixtures](../internal/cihealth/stock_job_resource_binding_test.go), [cadence fixtures](../internal/cihealth/resources_test.go), [sizing fixtures](../internal/cihealth/job_sizing_test.go), [cohort policy fixtures](../internal/cihealth/job_sizing_policy_test.go), and [advisory fixtures](../internal/cihealth/job_sizing_advisory_test.go). |
| Verified per-job resource attribution | **Capability contract and explicit unavailable state only.** The [source capability matrix](../internal/cihealth/attribution_capability.go) records what the GitHub attempt-jobs read, the GARM running-registration read and the Incus runtime-health read each prove, and that no documented source proves the provider-origin join or per-instance disk counters. [Claim validators](../internal/cihealth/attribution_claim.go) make independently verified provider origin and the exact enrolled repository scope mandatory and fail closed on any absent origin, unenrolled scope or contradictory join; the [verified-usage record](../internal/cihealth/verified_usage.go) carries the existing reducer's numbers only for independently proven assignment and runtime with positive coverage, under explicit verified/partial/stale/unavailable states, and collection stays unavailable until a supported read-only producer and exact retained history are connected. | Live collection stays unsupported: the documented matrix has no source for the original provider allocation, so a name, mutable provider label, timing, or separate TLS on both reads cannot authorize collection or attribution — even when every supplied field happens to match. See the [capability, claim and verified-usage fixtures](../internal/cihealth/attribution_capability_test.go). |
| Test reports and artifacts | **Offline contract; separate metadata reader.** A bounded JUnit report, independently bound to an exact artifact and attempt, can yield occurrence-level outcomes, counts and durations. The scoped GitHub reader returns run-level artifact metadata, including an optional GitHub-advertised SHA-256 pin, not the archive. The [trusted test report contract](test-report-provenance.md) adds a reviewed manifest, an authorized ingestion boundary, idempotent retention linked to the history scope, and deterministic rendering; run-only artifacts stay metadata and never render as job-level evidence. | An artifact name or its XML cannot prove attempt, job, shard, retry or reporter identity. An advertised digest neither verifies downloaded bytes nor identifies the producer or attempt. The parser does not retain labels or report bodies, infer tests outside the report, or fetch artifacts. See the [metadata fixture](../internal/demandrepair/ci_artifact_metadata_test.go), [JUnit binding, privacy and limits fixtures](../internal/cihealthreport/junit_test.go), and the [manifest, ingestion, store and render fixtures](../internal/cihealthreport/ingest_test.go). |

Sizing requires separately observed terminal evidence for the same job and
start time. A resource prefix can be fully measured without covering a
completed job: its measurements remain valid, but it cannot qualify for sizing.
An unconfirmed resource cutoff never counts as a completion for history or
freshness. An unconfirmed earlier job (including a retry) on the same
runner incarnation also cannot rule out overlap with a later job.

The offline sizing window consumer bounds the review to at most 30 days and
requires a recent primary completion before returning advice. The caller
supplies the review clock and maximum age. An out-of-window observation
invalidates the entire review rather than being silently dropped from a
supposedly complete cohort. Retries do not refresh primary evidence. This
consumer has no gateway or UI wiring and does not verify the data source.
A sizing cohort with overlapping job windows on the same runner incarnation
is rejected, including a retry overlapping a primary job. Touching windows
and simultaneous jobs on distinct incarnations are not overlaps.

A separate offline report-set comparison can match one exact workflow attempt
to a bounded, independently reviewed list of selected XML reports (artifact,
producer job, shard, framework retry and exact extracted-byte digest). Missing,
unexpected or duplicated reports reject the whole aggregate. Its counts
describe occurrences, not unique test names, and initial executions are kept
separate from framework retries. This does not authenticate the reviewed list,
prove archive provenance or prove that it covers all upstream tests.

## What remains unavailable

- **Stock-only job-to-resource attribution.** The stock reads in the matrix
  lack original-allocation and job-window evidence. The CI Health UI shows
  unavailable for those readings. The guarded writer path below supplies its
  own origin and window evidence when enrolled and qualified.
- **Live per-test results.** The timing view does not obtain authorized report
  bytes or prove their producing job, attempt and reporter. Artifact metadata
  and an offline parser do not close that gap. The offline contract in
  [trusted test report provenance](test-report-provenance.md) defines exactly
  what a reviewer must bind before any test-level result may be retained, and
  stays flags-off until an already-authorized archive reader and an
  independent producer binding exist.
- **Live resource recommendations in the dashboard.** The offline sizing model
  and its advisory projection (cohort eligibility policy, deterministic
  qualified recommendation view and the read-only dashboard panel) consume
  separately reviewed observations and are covered by local fixtures. Missing
  scope, coverage or risk evidence stays unknown; no live sizing, host budget,
  runner control or allocation authority follows from CI Health. The advisory
  route stays unavailable until a verified producer publishes a reviewed
  snapshot, and nothing in the view applies a recommendation.

## Disk display compatibility

A measured `disk-measured/v2` payload gives read and write counters separate
byte totals and positive covered durations. A sampled used-space peak has
its own sample count and ordered peak and last-sample timestamps. A measured
zero stays visible. Missing measurements have no numeric value.

The owner dashboard requests usage for current timing rows on the existing authenticated
CI Health timing GET with `X-GARM-CI-Usage: leased-v1`. A publisher with
qualified evidence includes the earliest applicable cutoff in the top-level
`usage_expires_at`. Both disk formats keep their existing per-job payload.
The browser removes usage at the earlier wall or monotonic cutoff, even
while the page stays open. Timing, navigation, and any independently
current history remain available.

## Retained workflow usage

The authenticated owner GET negotiates historical usage with
`X-GARM-CI-Retained-Usage: leased-v1`. The dashboard groups these readings by
reviewed workflow and identifies each job by run, attempt, and job ID. The
publisher selects up to 32 completed jobs from the same bounded history window
as workflow timing. It checks sidecar repository enrollment and original job
membership at the committed history revision. The latest retained terminal
start and end must agree with the recorded allocation's measurement window.

CPU and disk counters display interval coverage and memory displays its sampled
peak. A numeric zero means the corresponding counter or gauge measured zero.
Missing evidence is unavailable, expired evidence is stale, and contradictory
attribution is unverified. Historical usage has an independent display lease.

The running gateway keeps collection gated. Installed qualification needs an
authorized real job on an isolated native host with independent provider
allocation, process and cgroup custody across the entire job window. Validate
the managed repository/runner registration, authenticated observations,
coverage and revocation on that host. Each disk reading needs its own qualified
counter or gauge before it appears as measured evidence.

The exact writer-owned path uses
`capacity-tier1-writer serve --allow-experimental-tier1-writer --allow-tier3-job-usage`.
The opt-in requires a `job_usage` block with the reviewed GitHub configuration,
numeric repository and workflow identities, retained-history digest and cursors,
and distinct pinned history and usage directories. The usage dashboard has a
separate loopback TLS listener and private read token. Its configured
repositories must match enrolled Tier 1 repository, pool and provider routes.

If a bounded GitHub read is partial, the writer dashboard shows the exact
timing rows returned and marks the coverage partial. It leaves retained
history and counter attachments unavailable for that cycle. If retained
history persistence becomes uncertain, timing remains visible while the
writer fences further history and usage work for that process. Reopen those
paths only with a reviewed history and its current cursors. The core job
observer keeps running under its independent writer authority.

The writer shares the exact approved GitHub source with the timing collector.
It derives managed GARM registration scopes and native counter clients from the
active routes. In the enrolled `capacity-native-domain` capsule configuration,
set `control.enable_counter_custody` only for the qualified observer. The
command requires independent retirement enrollment, sealed capsule authority
and a qualified local procfs descriptor before it starts the owner listener.
The owner opens collection after authoritative START and withdraws it on
retirement or owner fencing. The writer verifies its own generation when
committing a job observation and closes collection when the generation is lost.
The active scaling gateway remains stateless. This path stays default-off
pending isolated real-job CPU/RAM qualification on the installed capsule.


| Producer | Dashboard | Result |
|---|---|---|
| Earlier timing-only producer | Updated | Timing and any retained history render normally. |
| Producer supplying usage without a display cutoff | Updated | Timing renders with usage omitted. |
| Updated qualified publisher | Updated | Each v2 counter shows its own coverage. For legacy totals, coverage applies to reads and the write coverage is unrecorded. |
| Updated publisher | Earlier dashboard | The request omits the capability header and receives the existing timing response, with any current history. |

Install the rebuilt dashboard assets through the configured admin assets
directory before enabling a qualified publisher. To roll back, disable
that publisher first and then restore the earlier assets. During a mixed
deployment, older assets omit the request header and a timing-only publisher
omits the enrichment. These changes preserve private timing history and
usage retention. The production gateway currently publishes timing only.

### Guarded directory fleet history

The fleet writer uses a separate source for dedicated-runner measurements.
Its pinned mTLS owner verifies the running Incus instance around each read
of the payload cgroup held since START. The writer timestamps both ends of
the request, checks the canonical stock registration and retains only the
latest 241 readings per original. A completed GitHub job with matching
original assignment can display readings that fell wholly inside that exact
job window, including after runner retirement. A missing dimension stays
unavailable. Per-runner disk read/write counters and occupied-volume gauges
are measured only when bound to the original allocation's verified loop/dm
device and private ext4 mount; host free space is never substituted. This
measures the runner allocation, including listener and init overhead.

The authenticated GitHub Actions job observation and stock registration
establish the original runner, job, workflow, attempt and measured window.
The signed directory intake enrollment restricts allowed workflows. It
does not identify the workflow file revision, job definition, matrix leg or
external-builder behavior of each job. Use the individual execution's sizing
review when checking a single profile. Cross-run numeric suggestions aggregate
only completed primary attempts sharing the exact workflow, immutable broker
profile revision and installed CPU/RAM shape, and withhold advice when risk,
outcome, freshness, span or coverage gates are unmet. See [timing and retention](ci-health-timing.md).
