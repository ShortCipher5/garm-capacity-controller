# Show workflow resource trends, sizing suggestions and anomalies

Status: implemented and tested as a read-only, optional dashboard consumer. Linux can join the real retained timing store to qualified usage; the stock runtime still cannot produce all required evidence.

## Scope

Reuse verified per-job handoff (#395), retained exact workflow history (#384), and advisory sizing (#383). Convert attributed observations into useful workflow insights without feeding them to autoscaling by default.

## Requirements

- Wire exact retained job usage into workflow views by immutable IDs, attempts and supported job/profile cohort. Aggregate only comparable work; expose sample count, coverage, provenance and window. Do not sum unrelated or overlapping peaks into invented workflow peaks.
- Build conservative sizing recommendations and baselines for CPU/RAM and supported disk. Show peak/typical values where supported, current vs baseline, direction and magnitude of anomalies, including both jumps and drops.
- Suppress advice/alerts when data is sparse, stale, incomplete, or when workflow revision or profile changes make the cohort incomparable. Retry observations must not inflate counts. Dashboard only; no paging or auto-resizing.

## Acceptance

Fixtures for repeated runs, workflow/profile changes, reruns and matrix jobs, missing versus measured zero, coverage floors, and positive up/down anomalies. Tests verify unsupported usage stays unavailable.

## Estimate and release boundary

4–7 engineer-days once the verified usage record contract is stable. Engineering estimate excludes rollout and access lead time. Build against disposable fixtures; no live infrastructure, GitHub installation, or production mutations are needed for this PR. Keep stock GARM and existing queue/runner ownership. Mark any unimplemented or unsupported path plainly; do not mistake a fixture or plan for active capability.

## Implemented consumer and remaining producer contract

The existing `/admin/api/v1/ci-health/sizing` response gains an optional history section, with no new endpoint, write controls, automatic requests or notifications. A qualified publisher calls `CISizingSnapshot.PublishWorkflowResourceHistory(enrollment, input)`; it must cancel the enrollment on loss of authorization, storage-lineage change, or shutdown. The history expires on the existing display lease. The dashboard compares one job's demonstrated CPU mean/interval peak, time-weighted RAM mean/sample peak and, only if independently supported and adequately sampled, occupied-disk peak. Up to 12 recent exact completions (including retries, separately labeled) can be inspected before enough baseline runs exist. No summed workflow peaks or smaller-runner advice are produced.

Qualification requires a bounded enumeration (at most 1,000) with the source, repository, workflow, SHA-256 definition digest, stable job definition, matrix leg, runner profile and profile revision positively associated with each exact run/attempt/job. Supply \#395's verified resource record, independent completion, outcome, risk status and installed shape; never construct usage from names, host headroom or allocation limits. Globally missing or withdrawn evidence prevents comparison; a dimension missing in any primary job cannot generate that dimension's signal. The latest successful primary is compared against at least 20 prior primary runs spanning seven days (not retries), using a median, a 10th–90th percentile band, a minimum 25% change, and a floor of 50 millicores or 64 MiB. The current completion must satisfy the configured freshness rule and be no older than 24 hours. A drop is descriptive, not a recommendation to shrink.

**Retained timing integration (Linux):** A qualified owner may use `PublishRetainedWorkflowResources(enrollment, history, selection)` instead of assembling timing rows. Supply the source checkpoint, exact job metadata and verified usage; the code enumerates the latest job membership from each retained attempt at that checkpoint, and obtains times and outcomes directly from the independently owned timing store. A changed checkpoint or contradictory identity, profile shape, or measured execution window is rejected. Missing job classification, retention or enumeration limits, and missing measurements prevent a complete comparison. The displayed snapshot is invalidated after any timing commit, history close or enrollment revocation without filesystem I/O on HTTP reads.

**Still required for live use:** the qualified runtime/history owner must publish the complete enumerable cohort above, not a selection of healthy jobs, and supply a cancellable enrollment tied to the actual source, capability and retained history generations. The existing single-job wire display is not such a cohort: it does not prove a whole workflow definition, job identity across runs, comparable runner profiles, risk coverage or membership completeness. Keep the publisher detached where those facts are unavailable. This PR does not fabricate a stock-GARM allocation join or change production.

### Gateway operation

On the full gateway, use an independently reviewed retained store and the `--allow-ci-health-timing` and `--allow-ci-health-retained-history` flags before adding `--allow-ci-health-workflow-resources`. This opt-in attaches the existing authenticated owner route; it does not enable scaling, start host sampling or authorize inter-repository reads. The separate observer-only `--observer-config` entrypoint does not accept this flag or attach this route. In the full gateway dashboard, load **Runner sizing (advisory)**. When a current stored timing cycle exists but the stock build has no qualified producer, it reports this explicitly, rather than displaying zero CPU/RAM or suggesting that timing collection itself failed.

After a positive timing commit, the gateway asks its local qualified source for one reviewed workflow/job/matrix/profile cohort from the exact approved workflow generations. Only the producer's metadata and verified records enter that handoff. The gateway reads the job membership, completion, outcomes and retry identities from the independently held timing store, at the same cursor. It checks the source, workflow, generation, review time, enrollment and local read deadline. A stalled optional producer is given at most two seconds of the timing worker's schedule; it can keep only its one worker slot until it actually returns, and a late result never publishes. Reads from the owner API never poll a service or disk. Lost timing authorization, a replacement history generation, cancellation or producer error withdraws metrics from subsequent reads without interrupting timing collection.

**Availability is eventual, not continuous.** The existing timing worker waits four minutes after a successful cycle (five minutes after failure). The positive timing proof and derived display lease expire after at most 120 seconds and may expire sooner. Even with a qualified producer, a check between valid leases can correctly show unavailable. Do not extend a lease or increase GitHub requests to hide that gap. Before offering continuously available insights, coordinate a separate owner-driven refresh and cadence with #395 and its retained-history authorizations. The browser has no push or background poll: refresh reveals an early server-side withdrawal; without a refresh an already-loaded snapshot may remain visible until its original bounded display expiry.

The stock build can attach the [installed signed-source reader](../workflow-evidence-protocol.md) from private configuration, after independent history review. It has no default producer: the metadata owner must positively bind definition/job/profile/cohort membership, and the capture owner must supply the qualified #395 lineage and exact sample window. Two pinned OS identities and signing keys authenticate the local reads. Neither source can declare capabilities. A stock name match, operator JSON, or CI fixture does not qualify either source. The dashboard remains advisory and scoped to one configured workflow; nothing here changes production.
