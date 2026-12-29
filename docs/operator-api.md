# Operator and team HTTP API v1

Use the [OpenAPI 3.1 contract](operator-v1.openapi.json) for field names, types, parameters, response variants and authorization alternatives. The [route table](#route-coverage) maps all 157 method and path combinations to console tasks. The original inventory covers source [89e7562e](https://github.com/ShortCipher5/garm-capacity-controller/tree/89e7562eff54840af2dd203e31739202f85fdd33). Contract 1.1.0 adds [typed host and group batches](bulk-preferences.md) to that inventory. Its version is independent of the installed build. Paths below are relative to `/admin/api/v1/`. Examples use fictional records, omit authentication material and make no requests.

## Choose the listener and principal

Start with the contract shipped at the installed revision. On the full reader get `capabilities`. With control credentials get `control-capabilities`. Check the build, site, generation, listener, backend, role, revision and each item's state, reason, action and validity. A missing catalogue on an older or restricted listener confers no additional rights. Never probe another listener with the same secret.

| Tag | HTTPS listener | Credentials and scope |
| --- | --- | --- |
| F | Active writer fleet dashboard | One fleet read bearer. Fleet-wide visibility. Use a separate session from management. |
| FG | Fleet dashboard or standalone gateway dashboard | The read bearer of the chosen listener. The store and configured sources determine coverage. |
| FJ | Either FG listener or the restricted job dashboard | Each has its own read bearer. Jobs-only exposes just overview and CI health for its approved sources. |
| M | Management-enabled writer dashboard | TLS 1.3, verified current operator client certificate pinned to the enrolled leaf **and** one management bearer. |
| T | Same writer with team access enabled | Verified current TLS 1.3 client certificate, active leaf grant and **no Authorization header**. Check the [role rules](team-access.md) for permitted subjects. |
| MT | Same writer | M or T. Some reports require a developer or repository administrator when delegated. The server checks the grant again before returning scoped data. |
| G | Standalone gateway dashboard | One gateway read bearer. |
| W | Standalone gateway dashboard | One gateway management bearer with the specific integration enabled. |
| P | Standalone gateway dashboard | Dedicated onboarding probe bearer. |
| S followed by a name | Standalone gateway dashboard | Dedicated bearer for the indicated service, including its own status reads. For example SRotation requires the rotation service token. |

Verify TLS server identity. Supply a bearer as one `Authorization` field using the Bearer scheme. Never put it in a query string, link, diagnostic, log or body. A delegated leaf cannot become a fleet reader by adding a bearer. Clear in-memory views on identity, authority or site changes. Keep private key handling outside the HTTP client payloads.

Use canonical paths, one occurrence of each parameter and no empty query delimiter. Writer controls reject queries and alternate encoded paths. Send one `Origin` equal to the HTTPS scheme and exact request authority including any explicit port, without a trailing slash, on changes and same-origin lookups. Writer control POST requires this. Some older gateway actions accept omission. Omit `Sec-Fetch-Site` in non-browser clients and use same-origin requests in the browser. Never follow a redirect with authentication. Send one `Content-Type` of `application/json` for JSON bodies. Use exact keys, omit unused optional members and reject duplicate, unknown or case-folded input keys locally.

### Disabled feature

For example, the operator catalogue may include the following fields in an item.

```json
{"id":"delivery-control","state":"disabled","reason":"feature_off","configured":false}
```

Hide the action and show the supplied guidance. A disabled standalone management call can return HTTP 404 with `{"error":"management disabled"}`. A missing route, unsupported backend, unconfigured source, expired evidence and a denied grant require different remedies. Use the current catalogue to distinguish them. Never infer installation approval from a configured feature.

## Reading results safely

Schemas describe the wire shapes across configurations. Properties can be absent on partial results and alternative actions. Open objects allow service-specific details. A structurally valid request still needs the exact selection, live prerequisites and approval required by that action. Treat unknown states as unavailable for changes.

* Preserve decimal identities as strings where specified, particularly repository, workflow, run, attempt and job in the timing views. Use lossless integers for numeric legacy IDs, counters, revisions and generation. Never round through floating point. Preserve UUIDs, hashes, handles, opaque cursors and revision strings exactly.
* Timestamps are RFC 3339, potentially with fractional seconds, unless explicitly numeric. Millisecond fields such as `from_ms` use Unix milliseconds. Team grant expiry in Unix seconds is distinct. Durations follow the field suffix or schema. CPU uses 1000 millis per core, memory and disk use MiB, and runners are counted in slots. Use the configured currency and rate version for cost reports.
* Respect the earliest applicable observation lease, grant expiry, review expiry or source withdrawal. A response timestamp does not renew underlying evidence. Missing or null data can indicate withheld, unavailable or uncollected information. An empty bounded list says only that this selection returned no rows. A measured zero is meaningful only with adequate coverage. Preserve omissions, partial flags and denominators on exports.
* A successful read can report `{"state":"unavailable","timing":{"attempts":[]}}`. This gives no evidence that the queue is empty. No dashboard response, preview or timeout authorizes releasing a charge.

### Authorized scoped read

With a developer grant for one repository, send `GET /admin/api/v1/team-waiting` using T. A possible HTTP 200 body is

```json
{
  "observed_at": "2026-04-10T12:00:00Z",
  "valid_until": "2026-04-10T12:02:00Z",
  "limited": false,
  "jobs": [
    {"source":"fixture","repo":"10","workflow":"20","run":"30","attempt":"1","job":"42"}
  ]
}
```

The list is bounded to 128 jobs. To explain one job send `POST /admin/api/v1/team-waiting` with the same certificate, exact origin and the selected object as the entire JSON body.

```json
{"source":"fixture","repo":"10","workflow":"20","run":"30","attempt":"1","job":"42"}
```

Read `key`, `state`, `confidence`, `next` and any options or wait estimate from the diagnosis. Discard the old selection on 404 and reload the scoped list. On 403 clear it and re-establish authorization. Never substitute a different attempt or a broader read.

### Queries, pagination and limits

| Example relative request | How to continue |
| --- | --- |
| `GET search?q=job%3A42&kind=job&offset=0` | Up to 128 bytes of search text. For the next page use `offset=20&snapshot=<returned digest>` with identical text and kind. Offsets advance by 20 up to 25000. Use the same fields in a JSON POST to `team-search`. |
| `GET outstanding?sort=age&offset=0` | Keep the same identity, host, state and sort filters. Advance by 25 and include `revision` from page one. Stop at `matches`. Restart from zero on a changed snapshot or revision. |
| `GET observations?synthetic=true&limit=100&from=2026-04-01T00%3A00%3A00Z` | Pass `next_before` back as `before` until absent or zero. Preserve filters. From is inclusive and until exclusive. Use true or false for coverage and synthetic. Request accounting with `accounting=true`. Raw query ≤4096 bytes, page ≤2 MiB. |
| `GET usage/fixture?limit=100&order=recent` | A JSON array of samples with host, sampled_at, cpu_used_millis, ram_used_mib, disk_used_mib and source. Use RFC 3339 since and until windows. Oldest by default, recent selects newest, both returned chronologically. Server observations use their own schema and omit order. Bound each reply to 2 MiB. |
| `GET timeline?source=fixture&repository=10&workflow=20&run=30&attempt=1&job=42` | Use an exact identity or a request key alone. For saved playback use the frame and matching scope from the returned index. Report parameters are bounded to 2048 query bytes where the report parser applies. |
| `POST chargeback` with `{"month":"2026-04"}` | Choose a billing month. Reauthorize at export and keep correction and coverage information. POST to summaries uses `{}`. These report POSTs are reads. |

For timing, send `GET ci-health` without a query. The optional headers `X-GARM-CI-Usage`, `X-GARM-CI-Retained-Usage`, `X-GARM-CI-Recorded-Results`, `X-GARM-CI-Partial-Assignments` and `X-GARM-CI-Timeline` each take `leased-v1` once for same-origin extensions. Honor `usage_expires_at` and recorded history expiry separately. For a fresh link request send just one current `X-GARM-CI-Job-Handle` or `X-GARM-CI-Run-Handle` on this GET. Recheck the returned identity before navigation. Do not forward dashboard authorization to the link. Timing and sizing documents are bounded to 1 MiB.

For [diagnostics](diagnostics.md), preview a window of at most 24 hours. Inspect omissions, size and checksum. Only the latest four previews are held, with single-use review valid at most 25 seconds. Export with the exact reviewed selection. Save the decoded `view.download` string as original UTF-8 bytes, at most 256 KiB. Do not save the enclosing JSON or reserialize the file. Re-preview on expiry.

### Conditional overview

Keep a full `GET overview` result (at most 2 MiB) in memory with its exact weak ETag, `X-Overview-Scope` and `X-Overview-At`. On the next request within the same authenticated session, send one `If-None-Match` equal to that ETag, including `W/` and quotes. A 304 has no body. Reuse the matching representation only if scope and tag agree and observation time has not regressed. Update only its read clock. Otherwise discard it and request a full copy. A 200 replaces the representation. Never share across identities or persist an authorization cache. The jobs-only overview always returns the small `{"mode":"ci-health-only","ci_health_available":true}` representation on success.

## Review, commit and recover

Record the original operation, actor, site, generation, subject, normalized input and preconditions privately before submitting a change. Generate a fresh nonzero 32-byte random ID encoded as 64 lowercase hexadecimal characters for fleet policy mutations, fleet document edits and team operations. Keep the same ID during the review and confirmation of that intent. Other endpoints use different fields and formats. A review digest binds the reviewed input and scope. It conveys no independent authority. Treat any review token as sensitive and short-lived.

### Stale preview

1. In **Fleet document**, `GET fleet-document` for a fresh export. Keep site, generation, revision and the complete document. Send `POST fleet-document` with these fields and `operation`. The `document` field is a JSON-encoded **string** of at most 440 KiB inside the 1 MiB envelope. For rollback use `rollback_before` in place of `document`.
2. Inspect `diff.before`, `diff.after`, `diff.changes` and `impact` on the uncommitted response. Reuse the original request with `review` set to `diff.review` and `impact` set to `diff.impact`. A scenario is preview-only. The review window is at most two minutes and ends sooner if its evidence expires.
3. Suppose a reservation changes before confirmation. HTTP 409 can have an empty body. Discard the review and impact pin, refresh the export, compare again and seek a new decision. Never update just the revision on an old approval. Check `committed` and the returned operation on success. On an ambiguous reply check the original operation in export history and current drift. This history is bounded to 100 entries. Resolve missing evidence against the authoritative audit.

For `POST team` select exactly one policy, action or request. Include generation and the current revisions for the action. Review without a digest, then submit the same operation and selection with the returned `review`. An accepted request can still await a decision. Re-read `team` including history after a lost reply. A policy change or expired grant invalidates the previous authorization.

### Lost acknowledgement

Suppose a `POST fleet-policy` broker replacement lost its response. Retain the original `operation_id` and use the same operator leaf, bearer and generation. A sample lookup and HTTP 200 result are

```http
GET /admin/api/v1/fleet-policy/receipts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

```json
{"operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","generation":7,"audit_sequence":52,"kind":"replace_broker_policy"}
```

Match the original ID, generation and kind, and correlate the audit sequence. A matching receipt establishes that commit. Read current policy separately because later edits may exist. A 404 means no matching receipt is visible to this lookup. A 503, changed generation or actor, damaged record or missing entry leaves the outcome unresolved. Keep the original intent and reconcile with the authority before further action.

| Family | Retry and readback contract |
| --- | --- |
| Fleet policy | One change per POST. The mutation response can report `replayed` for an exact recognized operation. A replay must preserve the original caller, generation, identity and payload. Look up the original first. Never reuse an ID for changed input. Scope previews and enrollment reload are separate actions without this receipt guarantee. |
| Standalone policy | Supply an optional lowercase hyphenated UUID `request_id`. Use `GET policy/receipts/{request}` with W to compare the exact `change`, `result_revision` and `recorded_at`. Duplicate submission can conflict. Without an ID, inspect policy and audit. The broker-policy PUT has no equivalent public lookup. |
| Document, team, batch, retention, budget, trials, upgrades and recovery | Read the corresponding view, history and current revision. Where a reviewed command applies, keep original IDs for correlation. Obtain a new review for a new decision. Escalate unresolved effects to their owner. |
| Guided setup | Send the exact target to the corresponding status operation after a lost confirm. A short-lived review may already have been consumed. Re-read original evidence where available. A historical disabled stage gives no activation permission. |
| Provisioning, worker wake, external delivery and GARM management | A 202 is acceptance. Inspect the operation, journal or outbox. Require owner evidence before resolving an uncertain result. Never automatically resend, provision again, transfer ownership or remove a charge. The original acknowledgement readback requires the original quoted `If-Match` and an empty body. |
| Other changes | No generic idempotency promise. Follow the route table and inspect the authoritative state and audit. A timeout, disconnect, late denial or response encoding failure can follow a committed write. |

### Failures and backoff

Check the HTTP status before decoding. Successful responses default to JSON. Metrics are text, 204 is empty and 304 uses the in-memory representation. Errors can be empty, plain text or a JSON object with `error`. Do not parse message prose for decisions.

| Status | Client action |
| --- | --- |
| 400, 405, 413, 415 | Check exact request shape, method, size, media and generation. Some decoders use 400 for oversized or stale input. |
| 401, 403 | Clear scope and check bearer, certificate, grant, origin and authority. A late refusal can require readback. |
| 404, 501 | Check listener, feature and authorized selection. Neither proves absence of a physical resource. |
| 409, 412, 422 | Refresh state, inspect prerequisites and compare again. A conflict can include a denied or uncertain operation. Check the original result first. |
| 503, other server errors or network failure | Back off on ordinary reads with bounded jitter. Respect any supplied retry interval. For writes use the readback rules above. |

Slot counts below are shared concurrency ceilings across that handler's routes. There is no guaranteed requests-per-second rate. Saturation can return 503. Coalesce refreshes and allow one outstanding read per selection. Stop polling on loss of authorization. Bound retries by the remaining lease and use a fresh read after expiry. A timed-out request may still have effects. Discovery and probe operations can create audit records even when initiated by a GET.

## Compatibility and migration

Version v1 preserves existing meanings, units and authority boundaries. Introduce optional capabilities additively. Gate extensions for strict older readers using explicit negotiation. Clients should preserve unknown response fields when appropriate, detect unknown states and send only supported request members. Version request documents separately from HTTP. For an incompatible change publish a new major path or representation, mark the old operation deprecated in its contract, document replacements, the overlap window, rollback and removal in release notes, and migrate readers before writers. No removal date is implied by this edition. Security withdrawal can disable an operation immediately.

| Existing integration | Migration and operator equivalent |
| --- | --- |
| Polling the whole console | Use `overview` for sign-in, then the requested report. Add conditional reads only after receiving a scoped ETag. Keep unconditional GET as the fallback. Use `metrics` for a configured scraper. |
| Unextended Jobs view | Begin with timing alone. Opt in to each supported leased header and remove the extension on downgrade. Reacquire handles on refresh. |
| Legacy fleet dry run | Re-export and regenerate the impact pin. The Linux [capacity-policy CLI](fleet-documents.md) maps export and status to GET, validate, diff and dry-run to preview, apply to comparison and commit, and rollback to a fresh inverse plan. Never replay an old unpinned review after downgrade. |
| Fleet-wide reporting for a team | Switch to the enrolled team session. Use team-search and team-waiting with exact scoped selections. Do not fall back to a fleet credential. |
| Local evidence | [capacity-observations](fleet-observations.md) manages the separate archive. [capacity-diagnostics](diagnostics.md) reads an exported file offline. Neither command performs a dashboard mutation. Other table entries identify console tasks or HTTP integrations and imply no dedicated CLI. |

## Route coverage

The inventory follows [shared dispatch](../internal/adminview/handler.go), [fleet registration](../cmd/capacity-tier1-writer/fleet_dashboard_linux.go), [controls](../cmd/capacity-tier1-writer/team_linux.go), [policy](../cmd/capacity-tier1-writer/fleet_policy_linux.go), [restricted jobs](../cmd/capacity-tier1-writer/job_usage_dashboard_linux.go) and [standalone setup](../cmd/capacity-gateway/admin.go). The [console client](../web/src/client.js) selects a subset. OpenAPI tags map to the principal table. The optional `x-source` entries identify Go declarations, and `x-limits` gives the route budget. For each change review the listener registrations, method switches, access gates, request decoders and every response branch together with the client and CLI. Update both files at the same revision.

| Intentional exclusion | Reason |
| --- | --- |
| Root, static assets and their HEAD requests | UI delivery only |
| Private writer RPC, provider lifecycle, custody, signing and reconciliation protocols | Independent authority boundaries outside the dashboard contract |
| Credentials, private keys and real deployments | Only public field definitions and synthetic values belong in examples |
| Unregistered helpers, fixtures and simulation internals | No supported HTTP route. Recorded playback remains a simulation. |

All rows below share the v1 prefix. A configured route can still be disabled or unavailable for the current scope.

| Method and relative path | Tag | Task | Shared limits and request budget | Readback or usage |
| --- | --- | --- | --- | --- |
|GET `overview`|FJ|Sign in|16 shared handler slots for full view, jobs overview separate|Also standalone gateway. Job-only listener returns only mode and availability. Conditional read on full listener only.|
|GET `ci-health`|FJ|Jobs|16 shared handler slots|Also standalone gateway. One handle at a time or optional leased-v1 extensions. No query.|
|GET `ci-health/sizing`|F|Job sizing|16 shared handler slots|Read current scope|
|GET `fleet-scopes`|F|Commissioning|16 shared handler slots|Read current scope|
|GET `readiness`|F|Readiness|16 shared handler slots, 10 s and 2 MiB|Read current scope|
|GET `database-health`|F|SQLite health|16 shared handler slots, 10 s and 2 MiB|Read current scope|
|GET `backups`|F|Backups|16 shared handler slots, 10 s and 2 MiB|Read current scope|
|GET `workers`|F|Workers|16 shared handler slots, 10 s and 2 MiB|Read current scope|
|GET `capabilities`|F|Feature availability|16 shared handler slots, 10 s and 2 MiB|Read current scope|
|GET `certificate-health`|FG|Trust|16 shared handler slots, 10 s and 2 MiB|Read current scope|
|GET `queue-targets`|F|Queue targets|16 shared handler slots, 10 s and 2 MiB|Read current scope|
|GET `host-forecasts`|F|Host forecasts|16 shared handler slots, 10 s and 2 MiB|Read current scope|
|GET `forecasts`|F|Job forecasts|16 shared handler slots, 10 s and 2 MiB|Read current scope|
|GET `metrics`|F|Scraper|16 shared handler slots|Read current scope|
|GET `reports`|F|Reporting|16 shared handler slots, 10 s and 2 MiB|Read current scope|
|GET `playback`|F|Playback|16 shared handler slots, 10 s and 2 MiB|Supply matching scope with a saved frame.|
|GET `search`|F|Search|16 shared handler slots, 10 s and 2 MiB, search 2 s|20 per page. Repeat snapshot for subsequent offsets. Refresh on conflict.|
|GET `timeline`|F|Timeline|16 shared handler slots, 10 s and 2 MiB|One request key or exact job identity.|
|GET `outstanding`|F|Outstanding|16 shared handler slots, 10 s and 2 MiB|Repeat revision for subsequent pages.|
|GET `observations`|F|Job archive|16 shared handler slots|5 s or 15 s with accounting. Default 100, max 256. Event payload 1 MiB. Follow next_before with same filters.|
|GET `server-observations/{host}`|FG|Server history|16 shared handler slots|500 default, 1000 max. Response ≤ 2 MiB.|
|GET `usage/{host}`|FG|Usage|16 shared handler slots|500 default, 1000 max. Use order=recent to select latest.|
|GET `capacity-states`|FG|Capacity|16 shared handler slots|Read current scope|
|GET `slot-reuse-holds`|FG|Outstanding|16 shared handler slots|Read current scope|
|GET `hosts/{host}/lifecycle`|FG|Servers|16 shared handler slots|Read current scope|
|GET `broker-policy`|FG|Policy|16 shared handler slots|Read current scope|
|GET `broker-profiles`|FG|Pool mappings|16 shared handler slots|Read current scope|
|GET `scaling-summary`|FG|Limits|16 shared handler slots|Read current scope|
|GET `profiles`|FG|Profiles|16 shared handler slots|Read current scope|
|GET `profiles/{profile}/estimate`|FG|Profile fit|16 shared handler slots|Read current scope|
|GET `profiles/{profile}/estimate/{host}`|FG|Profile fit|16 shared handler slots|Read current scope|
|GET `runner-mix/{host}`|FG|Mix|16 shared handler slots|Read current scope|
|GET `control-capabilities`|MT|Operator discovery|4 shared control slots, 15 s|Read current scope|
|GET `team`|MT|Team access|4 shared control slots, 15 s|Certificate grant scoped. 2 MiB response.|
|POST `team`|MT|Team review|4 shared control slots, 15 s, request ≤ 131072 bytes|Review then commit the same selection and operation against both revisions. Read history on lost reply.|
|POST `team-search`|T|Scoped search|4 shared control slots, 15 s, search 2 s, request ≤ 4096 bytes|Read only. Same snapshot rules as search. 1 MiB response.|
|GET `team-waiting`|T|Repository queue|4 shared control slots, 15 s|Developer or repository administrator. 1 MiB response.|
|POST `team-waiting`|T|Waiting explanation|4 shared control slots, 15 s, request ≤ 4096 bytes|Read only. Exact current job. 1 MiB response.|
|GET `workflow-detail`|MT|Workflow comparison|4 shared control slots, 15 s|Read only. Operator, developer or repository admin. Recheck access on export. 2 MiB response.|
|POST `workflow-detail`|MT|Workflow comparison|4 shared control slots, 15 s, request ≤ 4096 bytes|Read only. Operator, developer or repository admin. Recheck access on export. 2 MiB response.|
|GET `chargeback`|MT|Chargeback|4 shared control slots, 15 s|Read only. Operator, developer or repository admin. Recheck access on export. 2 MiB response.|
|POST `chargeback`|MT|Chargeback|4 shared control slots, 15 s, request ≤ 4096 bytes|Read only. Operator, developer or repository admin. Recheck access on export. 2 MiB response.|
|GET `summaries`|MT|Scheduled summaries|4 shared control slots, 15 s|Read only. Operator, developer or repository admin. Recheck access on export. 2 MiB response.|
|POST `summaries`|MT|Scheduled summaries|4 shared control slots, 15 s, request ≤ 4096 bytes|Read only. Operator, developer or repository admin. Recheck access on export. 2 MiB response.|
|GET `sharing`|M|Capacity sharing|4 shared control slots, 15 s|Optional policy documents. Read only.|
|GET `worker-control`|M|Worker control|4 shared control slots, 15 s|Read current scope|
|POST `worker-control`|M|Worker control|4 shared control slots, 15 s, request ≤ 4096 bytes|Read worker state. A manual wake is not a completion receipt.|
|GET `delivery-control`|M|Delivery review|4 shared control slots, 15 s|Read current scope|
|POST `delivery-control`|M|Delivery review|4 shared control slots, 15 s, request ≤ 2048 bytes|Read the outbox. Never infer non-delivery on timeout.|
|GET `diagnostics`|M|Diagnostics|4 shared control slots, 15 s|Read current scope|
|POST `diagnostics`|M|Diagnostics|4 shared control slots, 15 s, request ≤ 4096 bytes|Review the redacted manifest before export. Re-read the audit record.|
|GET `recommendations`|M|Recommendations|4 shared control slots, 15 s|Read current scope|
|POST `recommendations`|M|Recommendations|4 shared control slots, 15 s, request ≤ 4096 bytes|Read decision history. A draft has no policy effect.|
|GET `prediction`|M|Prediction|4 shared control slots, 15 s|Read current scope|
|POST `prediction`|M|Prediction|4 shared control slots, 15 s, request ≤ 4096 bytes|Read approval and preparation state. Never submit a second preparation.|
|GET `policy-trial`|M|Policy trials|4 shared control slots, 15 s|Read current scope|
|POST `policy-trial`|M|Policy trials|4 shared control slots, 15 s, request ≤ 4096 bytes|Check current trial, approval expiry and history.|
|GET `bulk`|M|Batch preferences|4 shared control slots, 15 s|Read current scope|
|POST `bulk`|M|Batch preferences|4 shared control slots, 15 s, request ≤ 65536 bytes|Use one target type per batch of up to 32. Review then apply with plan operation. Read Current before further handoffs.|
|GET `budget-settings`|M|Budget settings|4 shared control slots, 15 s|Read current scope|
|POST `budget-settings`|M|Budget settings|4 shared control slots, 15 s, request ≤ 131072 bytes|Review current rate version and history after a conflict.|
|GET `upgrade`|M|Upgrade planning|4 shared control slots, 15 s|Read current scope|
|POST `upgrade`|M|Upgrade planning|4 shared control slots, 15 s, request ≤ 131072 bytes|Signed review and readback. A hold is not a deployment receipt.|
|GET `retention`|M|Retention|4 shared control slots, 15 s|Read current scope|
|POST `retention`|M|Retention|4 shared control slots, 15 s, request ≤ 8192 bytes|Read cutoff and last operation before the next reviewed batch.|
|GET `maintenance`|M|Maintenance|4 shared control slots, 15 s|Read current scope|
|POST `maintenance`|M|Maintenance|4 shared control slots, 15 s, request ≤ 8192 bytes|Read locks, current phase and original inventory. Never replay a handoff blindly.|
|GET `runner-recovery`|M|Recovery|4 shared control slots, 15 s|Read current scope|
|POST `runner-recovery`|M|Recovery|4 shared control slots, 15 s, request ≤ 4096 bytes|Read back exact original and owner evidence. Never release based on absence here.|
|GET `sizing`|M|Sizing trials|4 shared control slots, 15 s|Read current scope|
|POST `sizing`|M|Sizing trials|4 shared control slots, 15 s, request ≤ 4096 bytes|Read trial and previous review before changing the profile.|
|GET `fleet-document`|M|Fleet document|4 shared control slots, 15 s|Read current scope|
|POST `fleet-document`|M|Fleet document|4 shared control slots, 15 s, request ≤ 1048576 bytes|Document string ≤ 440 KiB. Read history and drift. Stale review requires new comparison.|
|GET `fleet-policy/receipts/{operation}`|M|Policy receipt|Separate writer handler, no request-per-second guarantee|Read current scope|
|POST `fleet-policy`|M|Policy change|Separate writer handler, no request-per-second guarantee, request ≤ 262144 bytes|One change. Read receipts by original operation_id. Reload and previews are separate.|
|POST `incident-action`|M|Incident acknowledgement|Separate writer handler, no request-per-second guarantee, request ≤ 2048 bytes|Read incident state and revision before repeating.|
|GET `allocator-status`|G|Allocator|16 shared handler slots|Read current scope|
|GET `allocator-plan`|G|Placement|16 shared handler slots|Read current scope|
|GET `job-observer-status`|G|Job observer|16 shared handler slots|Read current scope|
|GET `demand-observer-status`|G|Demand observer|16 shared handler slots|Read current scope|
|GET `native-retirement-status`|G|Retirement|16 shared handler slots|Read current scope|
|GET `overhead-refresh`|G|Overhead|16 shared handler slots|Read current scope|
|GET `native-enrollment`|G|Enrollment|16 shared handler slots|Read current scope|
|GET `github-repository-catalog`|G|Catalog|16 shared handler slots|Read current scope|
|GET `github-repository-catalog/{id}`|G|Catalog|16 shared handler slots|Read current scope|
|GET `repository-identity-review`|G|Identity|16 shared handler slots|Read current scope|
|GET `onboarding`|G|Discovery|16 shared handler slots|Read current scope|
|GET `garm`|G|GARM management|16 shared handler slots|Read current scope|
|GET `garm/repository-preactivation-review`|G|Registration|16 shared handler slots|Read current scope|
|GET `garm/disabled-pool-stage-review`|G|Pool review|16 shared handler slots|Read current scope|
|GET `garm/repository-lifecycle/{id}`|G|Repository|16 shared handler slots|Read current scope|
|GET `policy/receipts/{request}`|W|Policy receipt|16 shared handler slots|Same-origin management read by original request ID.|
|POST `policy`|W|Policy|16 shared handler slots, request ≤ 8192 bytes|Read original receipt when request_id supplied. Otherwise refresh policy before acting.|
|POST `hosts`|W|Add host|16 shared handler slots, request ≤ 8192 bytes|Refresh state and any applicable receipt after an uncertain result. No automatic retry.|
|POST `profiles`|W|Profiles|16 shared handler slots, request ≤ 8192 bytes|Refresh state and any applicable receipt after an uncertain result. No automatic retry.|
|DELETE `profiles/{profile}`|W|Profiles|16 shared handler slots|Refresh state and any applicable receipt after an uncertain result. No automatic retry.|
|POST `profiles/{profile}/retire`|W|Retire profile|16 shared handler slots, request ≤ 4096 bytes|Refresh state and any applicable receipt after an uncertain result. No automatic retry.|
|POST `runner-mix`|W|Mix|16 shared handler slots, request ≤ 32768 bytes|Refresh state and any applicable receipt after an uncertain result. No automatic retry.|
|POST `broker-profiles`|W|Mappings|16 shared handler slots, request ≤ 4096 bytes|Refresh state and any applicable receipt after an uncertain result. No automatic retry.|
|PUT `broker-policy`|W|Policy|16 shared handler slots, request ≤ 262144 bytes|Refresh state and any applicable receipt after an uncertain result. No automatic retry.|
|POST `native-enrollment`|W|Enrollment|16 shared handler slots, request ≤ 4096 bytes|Refresh state and any applicable receipt after an uncertain result. No automatic retry.|
|POST `overhead-refresh`|W|Overhead|16 shared handler slots, request ≤ 4096 bytes|Refresh state and any applicable receipt after an uncertain result. No automatic retry.|
|GET `onboarding/connections`|W|Connections|16 shared handler slots|Read current scope|
|POST `onboarding/connections`|W|Connections|16 shared handler slots, request ≤ 16384 bytes|Refresh state and any applicable receipt after an uncertain result. No automatic retry.|
|POST `onboarding/probe`|P|Probe|16 shared handler slots, request ≤ 2048 bytes|Re-read probe results. Dedicated same-origin bearer.|
|GET `onboarding/profiles/{profile}/discovery`|P|Discovery|16 shared handler slots|On-demand discovery with separate audit. No automatic retry. Up to 2 MiB.|
|POST `garm/pool`|W|GARM review|16 shared handler slots, request ≤ 8192 bytes|Read management journal before resolving any unknown owner outcome.|
|POST `garm/repository`|W|GARM review|16 shared handler slots, request ≤ 8192 bytes|Read management journal before resolving any unknown owner outcome.|
|POST `garm/resolve`|W|GARM review|16 shared handler slots, request ≤ 8192 bytes|Read management journal before resolving any unknown owner outcome.|
|POST `garm/repository-original-ack-readback`|W|Original acknowledgement|16 shared handler slots|Empty body. Use quoted original If-Match. Precondition failure 412.|
|POST `garm/repository-link-policy`|W|Repository lifecycle|16 shared handler slots, request ≤ 4096 bytes|Reload exact repository lifecycle and ownership evidence before any further action.|
|POST `garm/repository-verify-removal`|W|Repository lifecycle|16 shared handler slots, request ≤ 4096 bytes|Reload exact repository lifecycle and ownership evidence before any further action.|
|POST `garm/repository-pause`|W|Repository lifecycle|16 shared handler slots, request ≤ 4096 bytes|Reload exact repository lifecycle and ownership evidence before any further action.|
|POST `garm/repository-resume`|W|Repository lifecycle|16 shared handler slots, request ≤ 4096 bytes|Reload exact repository lifecycle and ownership evidence before any further action.|
|POST `garm/repository-unlink`|W|Repository lifecycle|16 shared handler slots, request ≤ 4096 bytes|Reload exact repository lifecycle and ownership evidence before any further action.|
|POST `garm/repository-remove`|W|Repository lifecycle|16 shared handler slots, request ≤ 4096 bytes|Reload exact repository lifecycle and ownership evidence before any further action.|
|GET `ssh-inventory`|SInventory|Server setup|16 shared handler slots|Read current scope|
|POST `ssh-inventory`|SInventory|Server setup|16 shared handler slots, request ≤ 2048 bytes|Dedicated Inventory scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|GET `ssh-targets`|STargetRegistry|Server setup|16 shared handler slots|Read current scope|
|POST `ssh-targets`|STargetRegistry|Server setup|16 shared handler slots, request ≤ 20000 bytes|Dedicated TargetRegistry scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|GET `bootstrap`|SBootstrap|Server setup|16 shared handler slots|Read current scope|
|POST `bootstrap`|SBootstrap|Server setup|16 shared handler slots, request ≤ 4096 bytes|Dedicated Bootstrap scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|GET `firstboot`|SFirstBoot|Server setup|16 shared handler slots|Read current scope|
|POST `firstboot`|SFirstBoot|Server setup|16 shared handler slots, request ≤ 4096 bytes|Dedicated FirstBoot scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|POST `firstboot/preflight`|SFirstBoot|Server setup|16 shared handler slots, request ≤ 4096 bytes|Dedicated FirstBoot scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|GET `inventory-key-rotation`|SRotation|Server setup|16 shared handler slots|Read current scope|
|POST `inventory-key-rotation`|SRotation|Server setup|16 shared handler slots, request ≤ 4096 bytes|Dedicated Rotation scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|GET `native-preparation`|SPreparation|Server setup|16 shared handler slots|Read current scope|
|POST `native-preparation`|SPreparation|Server setup|16 shared handler slots, request ≤ 4096 bytes|Dedicated Preparation scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|POST `native-preparation/diagnostic`|SPreparation|Server setup|16 shared handler slots, request ≤ 4096 bytes|Dedicated Preparation scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|GET `native-registration`|SPreparation|Server setup|16 shared handler slots|Read current scope|
|POST `native-registration`|SPreparation|Server setup|16 shared handler slots, request ≤ 8192 bytes|Dedicated Preparation scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|GET `native-planning`|SNativePlanning|Server setup|16 shared handler slots|Read current scope|
|POST `native-planning`|SNativePlanning|Server setup|16 shared handler slots, request ≤ 8192 bytes|Dedicated NativePlanning scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|GET `native-assembly`|SPreparation|Server setup|16 shared handler slots|Read current scope|
|POST `native-assembly`|SPreparation|Server setup|16 shared handler slots, request ≤ 4096 bytes|Dedicated Preparation scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|GET `native-assets`|SAssets|Server setup|16 shared handler slots|Read current scope|
|POST `native-assets`|SAssets|Server setup|16 shared handler slots, request ≤ 4096 bytes|Dedicated Assets scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|GET `native-asset-plans`|SAssets|Server setup|16 shared handler slots|Read current scope|
|POST `native-asset-plans`|SAssets|Server setup|16 shared handler slots, request ≤ 4096 bytes|Dedicated Assets scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|GET `incus-setup`|SSetup|Server setup|16 shared handler slots|Read current scope|
|POST `incus-setup`|SSetup|Server setup|16 shared handler slots, request ≤ 2048 bytes|Dedicated Setup scope. Inspect current target and operation before any retry. Acceptance alone does not establish completion.|
|POST `incus-setup/group-stage/review`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/stock-stage/review`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/repository-origin/review`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/repository-handoff/review`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/link/review`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/group-stage/confirm`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/stock-stage/confirm`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/repository-origin/confirm`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/repository-handoff/confirm`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/link/confirm`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/group-stage/status`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/stock-stage/status`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/repository-origin/status`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/repository-handoff/status`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|
|POST `incus-setup/link/status`|W|Guided setup|16 shared handler slots, request ≤ 1024 bytes|Exact scoped review. Check status after lost confirmation. Never automatically repeat. No activation authority.|

## Reviewing permission changes

Review [operator-permissions.json](operator-permissions.json) separately from
the guide and OpenAPI changes. Each key is a method and canonical path
template. Its value selects the listener, principal and scope in the table
above. New operations require all three records. CI reports the method and
template for each permission case without credentials or request bodies.

The offline suite exercises the fleet and jobs reader wrappers, control
registration and certificate guard, separate gateway credentials, feature
gates and origin checks. Synthetic dispatch stops before external actions.
A disposable activated ledger exercises delegated report projection and
withdrawal before serialization reaches the caller. The permission suite
covers authorization boundaries. Successful backend operations still
require their feature-specific qualification.
