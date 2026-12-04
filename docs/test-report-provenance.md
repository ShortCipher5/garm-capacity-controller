# Trusted test report provenance and ingestion

This document specifies the opt-in contract for turning bounded JUnit report
artifacts into trusted, test-level history. It is the Plan 06 companion to
[CI Health timing](ci-health-timing.md) and the [evidence matrix](ci-health-evidence.md).
The code ships the offline contract, ingestion boundary, idempotent retention
and deterministic rendering, plus a separately usable opt-in archive reader.
No live ingestion or report display is enabled.

## What current authorized scope can prove

The existing CI Health reader (`internal/demandrepair`) already holds an
explicit, enrolled, read-only repository scope. From it, two observations are
available today:

- a run-scoped artifact listing (`ListCIRunArtifactMetadata`), where each row
  is metadata only; and
- a short-lived minted capability for one exact repository + run + attempt
  (`ReadCIAttempt`), which gates reads but does not identify producers.

GitHub's run-level artifact metadata carries no `run_attempt`, no job ID and
no producer attestation. An artifact name, its archive path, its XML content
and its creation time cannot prove the exact job, shard, framework retry or
source that produced the bytes. The existing reader already refuses to join
listing rows to attempts or jobs.

**Exact capability gap.** With the existing authorized read scope alone, a
listed artifact can be established only as `ProvenanceRunMetadata` (see
`internal/cihealthreport/provenance.go`). Test-level results require
`ProvenanceJobReport`: an independently reviewed binding of producer job,
shard and retry, plus byte-exact archive and extracted-entry pins. Nothing in
the current API or workflow establishes that binding without new out-of-band
review; this ticket therefore does not claim live test insights, request new
secrets or repo access, or change customer workflows.

## Bounded archive reader (not an ingestion source)

`demandrepair.NewCIArtifactZIPReader` uses the dedicated enrolled CI Health
GitHub API client with its existing Actions:read credential and rate gate.
A trusted caller must first provide a still-current server-minted
`CIAttempt`, the exact repository and artifact IDs, and independently
reviewed compressed byte count and SHA-256. Authentication goes only to
the configured GitHub API origin, using its fixed numeric artifact metadata
and [ZIP download](https://docs.github.com/en/rest/actions/artifacts#download-an-artifact)
routes. Authenticated metadata must still identify the same immutable
repository, run and unexpired artifact before and after the byte read.
Omitted metadata pins never replace the independent expected pin; conflicting
advertised size or SHA-256 vetoes the read.

The ZIP route must return one absolute HTTPS redirect to an exact pre-reviewed
DNS download host (no wildcards, alternate ports or additional redirects).
A new request built on a separate HTTPS client carries no API token,
client certificate, cookie, proxy authorization or Referer, and disables
compression. The signed redirect is only used in memory. The read consumes
at most the pinned compressed size plus one byte, up to the 2 MiB reader
ceiling (plus that one sentinel); a size, SHA-256 or framing mismatch, expiry,
scope drift or cancellation returns no bytes. No downstream signature,
XML parsing or artifact producer identity is inferred from a transport success.

Before live ingestion can be enabled, a separate independently enrolled
producer must establish the artifact/job/shard/retry and byte pins, and an
installed owner must verify those claims against exact current CI attempt
evidence. The durable history lifecycle and authorized dashboard consumer
must then wire that result. No browser, startup mode or production collector
calls the archive reader yet.

## The provenance contract

One artifact enters the trusted pipeline only as a `ReportManifest` row
(`internal/cihealthreport/manifest.go`) that binds all of the following,
reviewed out of band before ingestion:

| Claim | Field | Rule |
|---|---|---|
| source label | `source` | existing configured source atom |
| repository / workflow | `repository_id`, `workflow_id` | positive immutable IDs |
| run / attempt | `run_id`, `attempt` | positive; one manifest is one attempt |
| artifact | `artifact_id`, `archive_bytes`, `archive_sha256` | exact downloaded bytes, always required |
| producer job | `job.job_id` | required for job-level rows; absent rows stay run-only metadata |
| shard / retry | `job.shard`, `job.retry` | reviewer-bound shard and explicit integer framework retry; `0` means a known initial execution, never an omitted or null value |
| report entry | `entry_name`, `entry_bytes`, `entry_sha256` | exact extracted XML bytes; required exactly when `job` is present |
| case bindings | `cases: [{occurrence, case_id}]` | optional with `job`; reviewer-bound numeric case identity per occurrence |

Existing v1 producers must send the exact lowercase field names above. A
job-level manifest that previously omitted `retry`, set it to `null`, or
used alternate capitalization is now rejected in full. Reissue the manifest
with the independently known retry number; do not substitute zero for
unknown. When job/shard/retry provenance is unavailable, publish only a
metadata row, without job, entry or case claims. This does not change the
format of valid manifests.

On reopen, the v1 publication snapshot still uses its original capitalized
`Retry` field. A missing, null or repeated retry is rejected without rewriting
the snapshot. An already normalized `Retry: 0` from an older ingestion cannot
distinguish an explicit zero from one supplied by the old decoder. Preserve
ambiguous snapshots for review, do not use those rows as proof of a first
execution, and reingest only from independently established producer, shard
and retry evidence. There is no automatic repair.

The contract is opt-in and fail-closed:

- A row without a complete job-level claim is **metadata only**. It is never
  parsed as a report and can never render test-level results.
- A nil job, a nil retry, an entry claim without a job, or a digest that does
  not match the bytes demotes or rejects the row; nothing is promoted from
  names, paths or XML.
- Ingestion (`IngestReports`) re-validates everything against the caller's
  authorized scope (`ReportScope`, e.g. the minted attempt capability). A
  nil, revoked or mismatched scope refuses the whole ingestion. Cross-attempt
  evidence reuse is refused at retention time by the store.
- Ceilings are inherited from the bounded parsers: `MaxJUnitZIPBytes`,
  `MaxJUnitZIPEntries`, `MaxReportBytes`, `MaxCases`, and at most
  `MaxRetainedAttemptReports` (32) artifacts per attempt. Archive count and
  actual byte length are validated against the manifest before any hashing,
  for metadata-only rows too. Archive count is checked before allocating the
  archive index. Oversized archives, unsafe members, duplicates, digest
  mismatches and invalid XML refuse the entire ingestion; there is no partial
  publication.
- No tokenized URLs, logs, command or environment output, report bodies or
  raw archive bytes are persisted. Retained records carry bounded projections
  (counts, outcomes, durations) plus private pins used only for idempotency
  and reuse rejection, and optionally reviewer-bound per-case observations
  (`StoredCaseObservation`, bounded by `MaxCases` per report) so retry
  histories and rankings have real per-case data to work from.

## Offline producer preflight

`PreflightReviewedReportProducers` compares the selected report rows to
already-authenticated claims about the original artifact (ID, archive size and
digest, exact XML member and its size and digest, independently reviewed shard,
framework retry and optional case identities). A separate authorized jobs
projection must match the numeric job/check-run pair for the exact source,
repository, workflow, run and attempt. An artifact cannot cover two rows; a
job can cover different shards with distinct artifacts and one check run.
Run-only metadata does not pass as a producer claim.

This check does not authenticate producers or either source, discover missing
upstream shards not in the selected set, verify revocation or durable replay, or
replace archive verification. It does not change the live availability gate.

## Normalization and retention

`NewPublication` converts a validated ingestion into the retained form:
per-report totals, timed counts, exact mean/P95 durations, the exact total
timed duration, and any reviewer-bound per-case observations, each tagged
with artifact, job, shard and retry. Case IDs, class names, files and display
names are not retained; identity for cross-run comparison remains the
reviewer-bound numeric cohort identity used by `CompareReviewedCase` and
`RankReviewedCaseImpact`.

Retention is enforced at read time, not only by purge-on-write: a record at
or past the shared cutoff is excluded by `LoadPublication` and
`LoadScopePublications` even on an idle store with no save or restart since
it aged out.

A first execution (`retry: 0`) is stored and rendered separately from
framework retries, so a failed first run that eventually passes stays visible
as both facts. Missing shards are neither passed nor failed: expected slots
come only from reviewer-declared plan knowledge and render as `missing`.

Retention is linked to the Plan 05 durable history contract through the
shared surface in `internal/cihealth/retained_reports.go`:
`HistoryRetentionWindow` (30 days, equal to the durable history window),
`MaxRetainedAttemptReports`, `ReportRetentionScope` (the same
`HistoryScope` identity) and `RetainedReportKey`. Publications are retained
per scope, purged by that window, and a report proven for one attempt is
never retrievable as evidence for another attempt, run, workflow, repository
or source. The durable multi-writer lifecycle belongs to Plan 05; the store
here (`PublicationFileStore`) is the offline single-writer reference
implementation of the `Store` contract.

## Rendering

`RenderPublication` produces a deterministic, display-safe view: exact
canonical source references (`ReportLink` — numeric identities only, no host
or credential), sample counts, coverage (proved vs metadata-only vs missing
slots), exact aggregate means, and failure/error rates whose zero denominator
explicitly means "insufficient observations." `RenderCaseRankings` keeps
comparisons within one verified category; incompatible cohorts refuse rather
than merge, and the same display name can never join two cohorts. From
retained publications, `RankStoredCases` and `CaseHistories` give
deterministic rankings and per-case retry histories over the reviewer-bound
case observations (mixed scopes and over-ceiling observation sets refuse).
`CheckLiveAvailability` keeps live display disabled until producer trust and
the exact unexpired parent attempt are independently verified; rendered views
carry that gate label. There is no AI analysis, no deployment advice and no
speculative pass/fail guessing.

## Unavailable behavior and rollback

- Live ingestion is **unavailable**: there is no installed independent producer binding or approved integration of the
  separately supplied archive reader yet, so no gateway
  feature flag is added and no test-level results are claimed from live runs.
  Run-only artifacts remain visible as metadata only.
- Rollback: the change is additive and offline. Removing the configuration
  that points at a publication store file (or deleting that private file)
  drops retained publications; no other state is touched. Reopening the
  offline snapshot reads at most 8 MiB plus one byte to detect an overrun.
  Opening a damaged or foreign store file fails closed instead of truncating it.
- Follow-up dependencies: an independently enrolled and verified producer
  binding, an installed authorized reader composition, and the Plan 05 durable
  lifecycle and dashboard adopting the shared retention surface.

See the fixture regressions in `internal/cihealthreport/{provenance,manifest,
ingest,store,render,history}_test.go`; they use synthetic in-memory ZIP/XML
fixtures only and never contact GitHub, GARM, Incus or any runner
infrastructure. `TestEndToEndReportToRanking` proves the full chain from
reviewed manifest and exact bytes through retention to deterministic
rankings and retry histories, including that a tampered archive breaks the
chain at ingestion and that run-only metadata never ranks.
