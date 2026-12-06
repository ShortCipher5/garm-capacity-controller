# Source evidence for exact-job runner metrics

**Stock per-job CPU, RAM and disk usage remains unavailable.** GitHub can identify a job and its assigned numeric runner registration. GARM can report the registration on one scoped running row. The inspected interfaces supply neither the original provider allocation linking that row to an immutable Incus incarnation nor an independent boot ID and process-start tick value for that incarnation. CI Health can still show GitHub timing and the exact job link.

This record covers the interfaces exercised by repository fixtures at baseline `bcec648e354e002b660e1dd919b31c27f088cddc`. The pins below are code and fixture versions. Installed versions, deployed permissions, capture cadence and collection overhead require a separate authorized qualification.

| Read or join | Authenticated scope and units | Time and acceptance boundary |
|---|---|---|
| GitHub Actions REST, API version `2026-03-10` | An enrolled repository's attempt-jobs page can supply the source, numeric repository/workflow/run/attempt/job identifiers and a positive runner registration ID. The separate exact-job lifecycle read checks job/run URLs and declared phase. | The assignment receipt requires the original attempt proof and expires within 30 seconds, clamped by the attempt's own expiry. A completed exact receipt can supply job start and end timestamps. The arrival time of an active jobs page cannot establish execution through that instant. [Receipt and cutoff rules](../../internal/demandrepair/ci_runner_assignment.go) · [Exact job read](../../internal/demandrepair/job_lifecycle.go) |
| Stock GARM v0.2.1, source reference `154638445c3949c1958b01812f69d9a1e4d82684` | The managed capture binds an enrolled controller/source, repository, pool, provider, ownership fingerprint and row UUID to that running row's reported numeric agent ID. Ambiguous registrations and mismatched scopes fail the read. | The report carries the local inventory receipt time. Its lifetime expires 30 seconds after capture began and ends when its owner closes. A matching provider name or provider ID cannot prove the original allocation. [Managed registration](../../internal/garmapi/running_registration.go) · [Pinned provider review](../managed-provider-inspection.md) |
| Original provider allocation | An independently authenticated receipt would have to bind the original row and allocation to the exact daemon, project, instance UUID, generation and creation time. | No reviewed stock reader supplies this join. Separate authenticated reads, matching labels, sampled counters and absence of another candidate supply no receipt. [Capability contract](../../internal/cihealth/attribution_capability.go) |
| Named standalone Incus 7.0.2 instance and state | The reader requires a previously selected daemon/project and checks the expected instance UUID, generation, creation time and tags. Named state can report positive cumulative container CPU nanoseconds, current memory bytes and an optional cgroup-lifetime memory peak in bytes. | Metadata and two state GETs run within a 10-second bound. The sample timestamp is the start of the final state request. PID and process start time can expose drift, but the read supplies neither boot ID nor process-start ticks. Separate GETs cannot establish uninterrupted accounting. [Named state reader](../../internal/incusapi/runner_runtime_health.go) · [Counter semantics](../incus-runner-runtime-health.md) |
| Exact execution and counter window | The offline gate requires independent process-epoch evidence, the same verified row, agent and runner across both brackets, and separate job-execution evidence through the cutoff. CPU rates are millicores over covered intervals. RAM means weight sampled current usage by time. A sampled RAM maximum uses only the observed gauges. | The reducer accepts at most 4,096 samples across 24 hours and a maximum accepted interval of two minutes. Earlier evidence retains its source time. A missing sample, reset, replacement or ambiguous assignment cannot supply coverage. The cgroup-lifetime peak cannot supply the job peak. [Window checks](../../internal/cihealth/stock_job_resource_binding.go) · [Sampling rules](../../internal/cihealth/resources.go) |
| Job disk, external builders and steps | The named state reader exposes no qualified per-instance I/O totals or occupied-volume gauge. Host free bytes and requested disk limits answer different questions. Runner counters cover only work accounted to that runner's cgroup. | No fixture-derived qualification for attributable stock disk, external-builder usage or per-step resource usage. Preserve the omitted value. An unchanged counter can produce a measured zero only if a qualified source actually supplied both observations over a covered interval. [Coverage projection](../../internal/cihealth/verified_usage.go) |

The measurement builder and display projection check CPU, RAM and disk capability separately. A RAM-only source can retain a measured RAM gauge while unsupported CPU and disk inputs remain omitted. If every supplied metric lacks support, the job has an explicit unavailable result.

The positive resource fixture supplies synthetic original-allocation and process-epoch facts. Removing either blocks collection and suppresses measurements before projection. The source-specific fixtures also cover foreign enrollment, revoked or expired receipts, incarnation and counter drift, absent counters and short or partially sampled jobs. [Identity negatives](../../internal/cihealth/attribution_claim_test.go) · [Scoped GARM reads](../../internal/garmapi/running_registration_test.go) · [Incus reads](../../internal/incusapi/runner_runtime_health_test.go) · [Usage fixtures](../../internal/cihealth/verified_usage_test.go)

**Activation remains blocked.** An authorized isolated qualification would need positive evidence for the missing allocation and process links, exclusive assignment covering the measured interval, and the installed sources' actual metric scope and cost. This change adds no live producer, periodic collection or usage-to-sizing input. [Monitoring scope](https://github.com/ShortCipher5/garm-capacity-controller/issues/268)

### Native-owner sample budget

The native owner samples at 30 seconds, retains at most 2,891 observations
(2,881 possible in-window points plus bracket slack), and exposes at most
2,881 points or 512 KiB per authenticated response. The completed-job
collector shares the point limit. A delayed lookup inside the existing
two-minute closing grace does not count any post-end/straddling point against
the job window. It does not add those points to the measurement.

The original live physical hold **still expires after 24 hours from owner
acquisition** and is not renewed by completion lookups. A near-24-hour job is
measurable only if its pre-start and post-completion brackets fit inside that
hold and all existing joins remain valid. An exact 24-hour job cannot guarantee
both brackets and remains unbracketed; longer jobs are unsupported. Missing
edges or counter/gauge gaps remain partial or unavailable. Native cadence and
retention changes do not qualify additional metrics or other producers.

### Tier 1 lifecycle without Tier 3 metrics

The active `capacity-tier1-writer serve` write lane requires a reviewed
`job_lifecycle` object with `github_config` (the approved private GitHub
reader configuration file) and a complete `repositories` list of
`{garm_id, github_id}` pins covering that writer's activated scopes. Retain
the exact original owner TLS and registration pins already required by the
writer. Stock-only and read-only gateway modes do not use this configuration.

A previous `job_usage` section that already contains the same exact source
may supply that core input; if both sections name a source, they must match.
The writer starts exactly one lifecycle service. With Tier 3 flags off it does
not open a usage history store, counter transport or dashboard. It records
only generation-checked positive GitHub job evidence. Guarded drain and
retirement still require their original owner, physical proof and release gates;
recording a job or replaying its exact observation releases nothing by itself.
