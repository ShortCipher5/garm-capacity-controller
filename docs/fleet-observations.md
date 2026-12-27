# Fleet observation archive

The optional archive holds retrospective evidence for one writer lineage. It has no admission, cleanup, recovery, credential or dispatch authority. The local importer trusts its operator and the approved producer. It checks structure and scope but cannot authenticate provider claims. Verify provenance before import. Keep production and demonstration archives separate. Include only identifiers and approved metrics safe for every fleet reader. Never submit API payloads, credentials, scripts or private environment values.

## Start and upgrade

Build `go build ./cmd/capacity-observations` on Linux with CGO and the pinned SQLite driver. Set `ARCHIVE` to a new absolute private directory outside ledger, credentials, enrollment and incident state. Use a controlled parent without symlinks. Set `LINEAGE` to the commissioned writer lineage ID. The archive records its digest. The operator may choose a shorter policy or a smaller quota when creating it.

```sh
install -d -m 0700 "$ARCHIVE"
./capacity-observations -directory "$ARCHIVE" -lineage "$LINEAGE" -init -retention-days 90 -max-events 100000
./capacity-observations -directory "$ARCHIVE" -lineage "$LINEAGE" -verify
./capacity-observations -directory "$ARCHIVE" -lineage "$LINEAGE" < approved-batch.jsonl
```

For a separately approved future deployment, set the writer's `fleet_dashboard.observations_directory` to this directory. The fleet dashboard opens a read-only handle and checks the active lineage. The full fleet read role sees all imported rows. The scoped usage dashboard has no archive route. The optional provisioner `demand_garm.decision_history` configuration takes `directory` and `lineage`. Use only where the two roles can access the same observational archive without sharing their other files or granting further authority. Never relax role isolation to share a file. An unconfigured site needs no schema change or service restart for this development work.

At the next approved software upgrade, allow disk and startup time for the additive admission index `audit_by_original` on request key and kind. Follow the guarded runbook for a consistent pre-upgrade snapshot and disabled restore check. Keep the previous binary, assets and settings together. The index grants no authority and requires no manual data edits. Keep the writer incident journal in its own private directory and retain any standalone journal separately. Never restore two active writers.

The provisioner records successful selector evaluations, including refusals when no eligible route is available. Look for “scheduling history incomplete” in service logs. The bounded import can miss observations on failure. A proposal is never a reservation receipt. For separated roles, use approved offline JSONL transfer from the producing role. No background transport is included.

Archive version 1 starts empty. Initialization refuses any existing file and the reader rejects incompatible versions or another lineage. Retain original batches privately for replay into a new archive if changing retention. Old history cannot supply missing identities from today's policy.

## Supply and interpret evidence

One UTF-8 JSON object per line, up to 32 KiB each and 256 events per atomic batch. Unknown or repeated keys and future observations are refused. The example below is synthetic. Replace timestamps with actual observations within the retention window.

```json
{"source":"fixture","event_id":"q-1","kind":"queued","confidence":"provider","synthetic":true,"occurred_at":"2026-12-14T10:00:00Z","observed_at":"2026-12-14T10:00:02Z","repository":"10","workflow":"20","revision":"rev-a","run_id":"30","attempt":1,"job_id":"40","logical_job":"build","matrix":"linux-small","labels":["self-hosted"]}
```

The [event contract](../internal/observations/event.go) lists all fields, stage names and decision details. Use stable string IDs, numeric attempt and RFC 3339 timestamps. Repeat immutable identity on each relevant event. Use the original numeric repository, definition and workflow job IDs for matching lane decisions. Omit unknown dimensions. A producer with an explicit non-matrix job may supply a stable value such as `none`. Use an exact request ID for machine residency and lifecycle events. Terminal job results use `success`, `failure` or `cancelled` where observed.

* `provider` records a direct producer observation. `controller` records a controller observation such as planner evaluation. `inferred` is separate from measurement. Neither a decision nor a permission establishes execution. Guest readiness, actual runner registration and provider cleanup each need their own observation.
* `resources` contains reservations or configured quantities. A `sample` measures CPU millicores and byte or inode gauges. Use cumulative CPU seconds and network byte counters from the same original job, without summing cumulative values. Omitted measurements stay unknown. For server storage, omit job identity, provide the server and supply confirmed storage_total_bytes and storage_available_bytes or their inode equivalents for the measured scope. Available counts cannot exceed total counts.
* Record a completed residency interval with `occurred_at` inclusive and `until` exclusive on `prepared`, `idle`, `held`, `assigned`, `cleanup`, `unavailable` or `outage`. Observe it at or after the end. Explicit `prepared_hit` and `prepared_miss` events identify the original job. Record `cleanup_verified` only against the provider's exact original request, repository, server and pool. No observation can release a charge.
* Replaying identical retained events is safe. Changing an existing source and event ID pair's content rejects the batch. Send a new event ID for a distinct observation. Late delivery is supported within retention. Order by occurrence for chronology and sequence for retrieval. Conflicting job evidence needs review.

## Read and maintain

Use the existing fleet read role for `GET /admin/api/v1/observations`. Exact filters include `repository`, `job_id`, `workflow`, `group`, `server`, `profile`, `request_id`, `synthetic` and `kind`. Filter occurrence with `from` inclusive and `until` exclusive. Each page defaults to 100 events and permits 256, with a 1 MiB event payload ceiling. Pass `next_before` as `before` with otherwise unchanged filters. New arrivals appear on refresh. Retention can shorten the result. Optional `coverage=true` groups distinct repository and job IDs across matching retained rows independently of pagination and separates synthetic evidence. Inferred events are excluded. A sampled job has at least one sample and may still have inadequate coverage. Jobs never observed are outside this denominator.

The archive bounds retained rows by occurrence time and count. Defaults are 90 days and 100,000 events. Supported limits are 1–3,650 days and 1–1,000,000 events. Expiry is enforced on reads and pruned during import. Schedule `-prune` on quiet archives. The response includes cumulative removed rows. Size disk space for the configured maximum, indexes, SQLite journals and backups.

```sh
./capacity-observations -directory "$ARCHIVE" -lineage "$LINEAGE" -prune
install -d -m 0700 "$COPY"
./capacity-observations -directory "$ARCHIVE" -lineage "$LINEAGE" -backup-to "$COPY"
./capacity-observations -directory "$COPY" -lineage "$LINEAGE" -verify
```

Backup uses SQLite `VACUUM INTO` and refuses an existing destination. Keep failed snapshots isolated. Verification checks the archive version, lineage, SQLite quick check and query compatibility. Inspect restored history separately with no live authority. Operational ledger recovery remains subject to the guarded runbook. To roll back the optional feature, remove the new settings before returning to an earlier binary and keep the archive private.

## Reviewed retention

Open **Storage and retention** with the management certificate and token. The inventory separates ledger projections from other owners. The UTC pin is a half-open range on managed records. Export or take a consistent snapshot of separately held evidence before an investigation. A dashboard pin cannot extend a remote archive, a recovery rotation or a rolling projection.

|Class|Starting policy|What remains|
|---|---|---|
|Host samples|7 days minimum|Hourly sums per host and source with observed N|
|Hourly|90 days minimum|Daily sums with the original denominator|
|Job completions and recovered incidents|12 whole months, minimum 4|Pseudonymous terminal summaries from reporting after opt-in, then daily observed counts by result or severity digest|
|Daily|24 whole months, minimum 12|Cumulative sums and counts per subject and source|
|Observation events|Existing immutable age and quota|On expiry up to 512 per import or prune become verified monthly counts by kind, confidence and simulation flag. Repeat until expired is zero. Older pre-upgrade removals have no reconstruction.|
|Report samples, publications and incident journal|Separate configured projection limits|Private rolling snapshots and correction editions stay under their publisher. Active incidents remain in custody.|
|Downloads and recovery sets|Recipient and backup custody|No stored browser export. Rotate verified consistent recovery sets under the backup policy.|
|Audit, authorisations, operations, ownership, originals, grants, seals, checkpoints and release proofs|Protected indefinitely|No retention action targets these records.|

Before takeover the collector keeps its seven-day default, rounded down to a UTC day boundary, with verified rollups. Review the estimated payload bytes (excluding indexes and WAL), eligible range, denominator and pins. To forecast space multiply the observed average bytes per row by expected observations per day and retention days, then reserve separate index, journal, copy and growth headroom. No disk space return is implied. Below 64 MiB free the ledger compactor stops. The management action `start` freezes policy and reference date. New settings require a new review. `batch` applies up to 256 candidates from one class. Repeat after checking each readback, ending with an empty batch. A failed rollup rolls back its page. A failed commit needs readback by operation before retry. `cancel` leaves automatic expiry suspended. Start another plan to resume. Once managed, schedule operator reviews to avoid growth.

SQLite transactions isolate readers, downloads and consistent backup snapshots from partial batches. Never copy a running WAL database file alone. A reviewed archive setting change requires a separate archive, approved original replay, count and scope reconciliation, and a separately approved reader cutover. No in-place edit. Late events within the open window can join future rollups. A closed input horizon rejects old sample writes and excludes reobserved terminal summaries from reaggregation. Preserve late corrections separately for review. Empty hours have no row. CPU millicores and RAM and disk MiB are sums of gauges, divided by N for means. No sums are elapsed usage. Losing sample timing reduces confidence in peaks. Forecasts still require their original detailed observations.

### Synthetic reconciliation

Start with 302 old raw rows, 12 pinned, one unresolved original and no hourly rows. A late unsealed observation brings raw to 303 and eligible to 291. If all eligible rows share a host, source and hour, the first page leaves 47 raw and one hourly row with N=256. An interrupted second page leaves exactly those counts. Resume from committed state to reach 12 raw and N=291. A changed pin or policy invalidates the old review. An exact old replay behind the watermark cannot increment N. The original remains charged throughout, including after cancellation.
