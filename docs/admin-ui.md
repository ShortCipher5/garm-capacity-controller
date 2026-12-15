# Ledger management UI

The [strategy walkthrough](strategy-review/README.md) covers delayed-job review, historical comparisons, incident digests and private shift reports. The [management guide](management-983.md) specifies seven-day encrypted draft scope, recovery and uncertain-write behavior. Enable [historical capture](producers-983.md) only for the reviewed full-fleet audience.

**Job archive** uses the optional [fleet observation API](fleet-observations.md) with full fleet read access. Deploy matching UI and writer assets. The leased timeline uses `X-GARM-CI-Timeline: leased-v1`. Older clients retain their existing interval shape. Use [one evaluator per scope](../deploy/fleet-monitor/README.md).

The optional recorded job field `create_to_start_claim` uses the existing observed-endpoints span format. Its nanoseconds cover one pair of writer authorizations on the original charged request. Missing, repeated or out-of-order decisions provide no duration. Deploy matching admin assets with the writer because old clients strictly validate recorded job fields.

The React client in `web/` is an experimental **real ledger view**, not a simulator and not a production qualification. It has no synthetic fallback. It reads the same-origin `GET /admin/api/v1/overview` API on the separate TLS admin listener. An explicitly enabled separate management role can edit bounded ledger policy. It cannot access the provider RPC surface or perform Incus mutations. Separately configured experimental Garm settings controls can write bounded existing pool/repository settings under their own explicit opt-in; they do not register resources, change native placement or retire runners. See [existing Garm settings](#existing-garm-pool-and-repository-settings) below.

See the [operator handbook](operator-handbook.md) for the commissioning sequence, readback, metrics, exports and screenshots.

## Build

Requires Node 22.12+ (or a supported newer version) and npm:

```sh
cd web
npm ci
npm test
npm run typecheck
npm run build
```

Set the gateway's optional admin asset directory to the absolute path of `web/dist`. See [backend admin configuration](read-only-admin.md#optional-configuration) for listener, TLS and read-token setup. The built page uses self-hosted JavaScript and CSS only; it works with the admin handler's strict Content Security Policy. No external fonts, analytics, CDN scripts or inline scripts are required; no provider credentials are bundled. There is no standalone demo server or external backend URL setting. The Vite development server alone does not supply the admin API.

See [everyday operations](fleet-operations-938.md) for dashboard reads, personal filters, offline planning and the optional independent monitor.

## Connect and disconnect

Enter the admin service's 64-character lowercase hexadecimal read token. It grants only read access to this admin API, not provisioning permission. The client sends it in the Authorization header, never in a URL, cookie, localStorage or sessionStorage. The input clears immediately on submission. The token and rendered ledger data are discarded on disconnect, cancel, request failure, rejected authentication, or page exit. Reloading requires reconnection. The browser or a password manager may have its own behavior; client-side memory is not an operating-system secret vault.

Requests are same-origin, omit credentials, disallow redirects, and disable caching. Only one current request can update the screen. Cancellation, disconnect and reconnection fence late responses so an interrupted request cannot reopen an old session. The read token stays in memory. Manual refresh is the default.

**Refresh overview every minute** opts the connected session into polling
while the tab is visible and online. Select one, two or five minutes. By default
only an already loaded scaling summary follows the overview. Explicitly
include job, capacity and server reads to refresh those panels as well.
**Refresh fleet** refreshes these sources once. **Refresh snapshot** keeps
the narrower overview action. Each feed has its own freshness deadline.
Job refresh can discard temporary analysis, so save filters first. A hidden tab or lost connection invalidates
the displayed health until a fresh read. The controller's
`observation_valid_until` bounds freshness even between reads.
Warning preferences are local to this browser. Disk warnings apply to
both bytes and inodes. Resetting preferences removes the saved thresholds.
These controls provide no unattended alert delivery.

Refresh obtains another snapshot without changing the ledger. The displayed timestamp identifies the snapshot's server time. Host health and freshness reflect the stored observation, not a new physical-host probe. Admission readiness and experimental provisioning enablement are separate indicators, not a certification of operational safety.

## What is shown

- Global, host and pool allocations versus declared budgets in millicores, MiB and runner counts.
- Configured host mode, last observed health, observation freshness and whether new claims are paused.
- Conservative accounted resource-state counts and ledger audit events, newest first.
- Explicit empty states when the real ledger has no hosts, pools, resources or audit records.

Server cards show charged runner slots by recorded state, available filesystem readings and Incus project guest observations. The guest chart supports UTC dates and hours and displays up to 500 recorded points from the selected window, grouped by source. CPU rates are in millicores and memory and disk usage are in MiB. With `--allow-experimental-monitoring`, the gateway collects from its existing verified Incus endpoints every minute and prunes guest history older than seven days in bounded batches. The **Whole-server and runner history** panel shows retained runner states and independently authenticated OS measurements when configured. [Signed server history](#signed-server-history)

Budgets and allocations describe policy and ledger charges. Unknown and failed resources remain charged. Existing idle runners may receive jobs after admission pauses. Check the drain assessment for remaining work before removing a server. Separately configured experimental Garm settings controls are documented below.

### Signed server history

An activated writer with its fleet dashboard enabled retains runner-state observations every minute. The ordinary gateway retains these observations when monitoring is enabled or `admin.host_observations` is set. History keeps up to one sample per server per minute. Set `host_observations.retention_days` to a value from 1 to 7 on the collector. The default is seven days. Each sweep prunes expired observations in batches of up to 5,000. Open **Whole-server and runner history** on a server card to choose a metric, a UTC day and hour, or the latest observations. The runner history selector also shows reserved CPU, RAM and storage recorded in the same ledger snapshot. Older observations without those values remain unavailable for that interval. Each point carries its source timestamp. On hosts with Linux PSI, the signed OS history shows memory and I/O stall percentages from the kernel’s ten-second average. I/O stall time covers the host, while throughput covers the identified root block device. Failed or unsupported measurements leave gaps and previously recorded readings stay historical.

For Linux OS readings, use the reviewed `garm-inventory` SSH account and install the updated restricted inventory helper that implements `garm-host-metrics-v2`. The helper uses a dedicated lowercase hex Ed25519 seed in an owner-only file at `/etc/garm-capacity/host-metrics.seed`. An approved wrapper may select a different protected path through `GARM_HOST_METRICS_SIGNING_SEED_FILE`. The collector authenticates the existing SSH host key and verifies the signed challenge response with the independently enrolled observation public key.

Set `host_observations` under `admin` in the ordinary gateway configuration or `fleet_dashboard` in the active writer configuration. Its `ssh_key_files` object maps existing SSH credential aliases to absolute protected key paths. The `hosts` object keys each source by its enrolled controller server ID. Each value has the existing `inventory` settings, `signing_public_key` as lowercase hex, and `host_binding_sequence` from that server's `monitoring_binding_sequence` in the authenticated overview. Confirm the SSH target is the OS associated with that server before recording the mapping. Configurations with a changed host binding require fresh review. Older inventory helpers produce unavailable OS measurements while the ledger history continues.

CPU non-idle includes I/O wait and steal. Load averages cover one, five and fifteen minutes. Memory availability uses Linux `MemAvailable`. Storage capacity covers `/`. Disk throughput uses the exact root block device in Linux diskstats and is absent when the filesystem cannot be matched to one block device. The observer continues to provide separately reviewed pressure diagnostics where enabled. [Observer dashboard](observer-dashboard.md)

### Update active writer OS monitoring

To add or revoke OS readers without restarting the active writer, configure
`fleet_dashboard.host_observation_roster_file` with an absolute path outside
the enrollment directory. Leave `host_observations.hosts` empty. Keep
`ssh_key_files` and `retention_days` in the protected startup configuration.
Precommission the credential aliases needed for later hosts.

The private roster is a JSON object with `writer_generation` set to the
current numeric generation and `hosts` in the format above. Begin with an
empty object for `hosts`. After enrollment, independently verify the OS and
signer, read the binding sequence from the authenticated overview, then
atomically replace the file in a trusted directory. Use the writer owner
and mode 0600. Remove a host from the roster to stop subsequent probes.

Each sweep loads the roster again. A missing, malformed or wrong-generation
file disables those OS probes. A changed roster during a sweep discards
in-flight OS samples. Ledger observations continue. Recheck the file,
credential alias, current binding sequence and writer generation when metrics
are unavailable. Rotating the credential file allowlist requires a reviewed
startup configuration change.

## Verification

```sh
cd web
npm test
npm run test:ui
```

The browser suite builds the production assets and launches a disposable loopback TLS server using the **actual Go admin handler and SQLite store**, with explicitly test-only inventory. It never contacts Garm, Incus, runner infrastructure or any external API. Go 1.26.11 or newer, CGO and a C compiler are required. Set `GO_BINARY` if `go` is not on PATH. Install Playwright's Chromium using its official installer, or set `CHROMIUM_PATH` to an existing Chromium executable. The fixture generates a fresh in-memory TLS key on every run. Its SHA256 public-key (SPKI) fingerprint is written to an ignored, temporary `.admin-test-spki` file before the server becomes ready and removed at shutdown. The browser trusts only that exact test key using a worker-scoped Chromium SPKI allowlist, including for credentialless fetches. Browser-wide certificate bypass is not enabled, and production application TLS and `credentials: "omit"` remain unchanged. Playwright’s server-readiness probe alone ignores the disposable self-signed certificate.

The fleet listener shows servers and repositories already commissioned on its
writer. To offer the operator a direct route into the site's existing private
setup gateway, set `fleet_dashboard.commissioning_console_origin` to its HTTPS
origin (scheme, host and optional port). **Prepare a server** and **Prepare a
repository** open that gateway's Add Server workflow in a separate browser
session/tab requiring its own credentials. When the address is omitted, the
fleet view identifies the required gateway workflow. The stateless active
gateway has no admin listener. Initial host/pool commissioning precedes the
first writer activation. Handover changes the writer authority and generation
while retaining the enrolled scopes. On the fleet listener, open
**Repositories → Commissioned pools**, load the writer's current view and
select **Review pool capacity** on an enrolled zero-limit pool. Review the
original host, group, pool, size, receipt sequences and resulting repository
limit, then authorize the change with the enrolled operator certificate and
separate token. Reload to verify the saved limit. A paused repository uses its
saved-limit resume workflow. [Prepared stock onboarding](production-handoff/tier2-prepared-stock-onboarding.md)

## Expanding and contracting an active fleet

An already activated writer can enroll additional guarded-dir hosts,
repositories and pools without restarting the writer process or interrupting
running jobs. Set `fleet_dashboard.enrollment_dir` to an absolute, owner-only
(`0700`) directory containing one `<name>.json` bundle per staged scope:

- `id`: unique bundle identifier.
- `inventory`: the host's `dirinventory` client configuration (endpoint, pinned
  server SPKI, mTLS files, host alias and host identity digest). Pre-staged
  readers for hosts not yet enrolled in the ledger are ignored by
  reconciliation until enrollment commits.
- `profile_recipe`: the same deployment-owned first-birth recipe object used by
  `broker_profile_recipes_file` (managed stock endpoint and client TLS, pool
  authority, execution image, `first_birth` commissioning witness and native
  policy, and `allowed_sizes`).
- `lane_template` (optional): a `lane_template_only` guarded-dir writer entry
  with pinned custody/fence/owner TLS references, initial commissioning reader,
  numeric repository ID and approved workflow IDs.

The writer loads bundles at startup, after each committed enrollment, or when
the operator selects **Reload staged enrollment bundles**. Loading a bundle
registers only its inventory reader and profile recipe while its pool is
unenrolled; its lane template and provisioner identity activate only after the
ledger holds the exact scope. Each staged first-birth recipe requires a
matching inventory reader. Review and confirmation challenge that reader
and compare the machine identity and boot with the independent host
witness. These checks cannot satisfy the post-commit reconciliation barrier.
Unreadable or ambiguous JSON files block reload. Check the staged directory,
inventory pins and independent rollout approvals before retrying.

In **Repositories → Commissioned pools → Add server, repository & pool after
activation**, select a staged host/pool recipe, a compatible saved runner size,
commissioned host and pool budgets, and repository weight and priority.
The staged recipe pins the outer group ID. For a new group, enter a name and
CPU, memory, disk and runner ceilings. This adds only the commissioned pool.
When the server or repository already exists, the preview shows its retained
host budget or scheduling settings. Edit those separately in fleet policy.
Review and confirmation both reread the deployment recipe and trust material.
If a bundle was removed, changed or duplicated, restore the intended reviewed
configuration or request a new review before committing.
**Review scope enrollment** observes the live commissioning witness and stock
pool, then returns a digest-bound impact preview. Confirming with an audit
reason, the enrolled operator certificate and the management token commits in
one `BEGIN IMMEDIATE` writer transaction (`enroll_active_scope`): the host is
added paused, the repository/pool caps start at zero, group membership is
validated against fresh uncharged state, and readiness closes until a fresh
complete post-barrier inventory covers every host. Enable the host under
**Servers → Ledger policy management**, enable first-generation pool capacity,
and complete the native GARM pool-enable handoff before queued jobs can
reserve capacity.

**Review drain & detach** on a commissioned scope lists every blocker to safe
removal: non-zero repository/pool caps or warm idle, active or unknown
reservations, live inventory, unused grants, unreleased guarded-dir lanes, or
a stale inventory barrier. A server losing its last pool must be paused
or draining with no remaining charges. Keep at least one configured server
and move any other group members to eligible servers first. An edit to host
policy or group policy invalidates the preview. Once drained and paused,
**Confirm detach drained scope** (`detach_active_scope`) removes the pool from active placement, removes
the repository if it was its last pool, and drops emptied groups. A server
still serving sibling pools keeps its other memberships and enrollment. Only
removing the final pool removes the host and revokes its controller enrollment
and monitor adoption. Immutable
pool profiles, native domain bindings, historical job records and audit events
are preserved; native GARM unregistration remains operator-owned and GitHub
repositories are never deleted. Both mutations are journaled by original
`operation_id` and recoverable through **Recover a reviewed policy change**.

The active writer smoke uses the same production assets with a disposable activated ledger. It verifies that a browser must present the enrolled operator TLS certificate and the separate write token to save a profile, remap an existing pool to a commissioned size, or change commissioned group limits. To run it from the repository root after building the web assets and installing Chromium, use `GARM_ACTIVE_FLEET_BROWSER_ASSETS="$PWD/web/dist" go test ./cmd/capacity-tier1-writer -run '^TestActiveFleetBrowser$' -count=1`. To run the active expansion and drained-detachment journey in Chromium against a two-host/two-repository activated ledger, use `GARM_EXPANSION_BROWSER_ASSETS="$PWD/web/dist" go test ./cmd/capacity-tier1-writer -run '^TestActiveFleetExpansionBrowser$' -count=1`.

Browser checks cover real authentication and ledger values, repeated refresh, failed authentication and reconnect, interrupted login cancellation, logout and late-response fencing, failed refresh, page exit, reload and back/forward behavior, empty browser storage, mobile overflow, and desktop/mobile screenshots. The client unit suite separately verifies exact read-only fetch options, malformed payload rejection, disconnect fencing and stale-failure isolation.

These tests are local evidence, not live deployment or infrastructure qualification.

## Scheduling across groups

In **Scaling groups**, set the outer group priority and fairness weight.
A higher priority wins among jobs that fit. A job waiting 30 minutes takes
precedence in queue order. Queued jobs precede spare capacity. Hard limits
and placement checks apply at every priority.

With all group weights at zero, equal-priority groups use the repository
ranking directly. A positive weight enables group sharing. The planner
compares each group's largest share of global CPU, RAM, disk or slots
divided by its weight. Smaller values go first. Groups at zero use weight
one in this mode. A group with weight two can therefore use twice the
dominant share of a peer with weight one at equal priority. The result
depends on demand, sizes and which servers have room. A subdivision
inherits its parent’s scheduling order and retains its own caps.
Review the change, save it with operator authorization and reload to verify.
Editing priorities or weights never preempts an existing runner.

## Changing an active pool's runner size

Set `fleet_dashboard.broker_profile_recipes_file` to an absolute path to a private recipe file and configure `fleet_dashboard.write_token_file`. The writer loads the file at startup. Each recipe contains the existing pool authority, its managed stock endpoint and TLS identity, the enrolled native policies, and an `allowed_sizes` object keyed by saved profile name. For example, `"allowed_sizes":{"medium":{"cpu_millis":2000,"ram_mib":4096,"disk_mib":8192,"runners":1}}` commissions that exact size for the recipe. Updating a saved profile requires the deployment recipe to cover its new dimensions before it can be mapped.

In **Pools → Pool runner-size mappings**, load the current mappings, select the template and saved size, review the previous revision, then submit with the enrolled operator certificate and separate management token. The writer checks the original stock repository, provider, pool, image and native domains, requires a fresh reconciliation and refuses the change while any pool allocation is retained. A successful receipt identifies the audit event and future grants use the new mapping. Previous mapping revisions remain available to job history. If the response is lost, use **Recover a reviewed policy change** in the same panel to look up the original operation ID.

## Experimental ledger policy editor

Management is **off by default**. Supply a separate owner-only `admin.management_token_file` containing an independently generated 32-byte random lowercase-hex token, and start the gateway with `--allow-experimental-management`. Both are required; a file without an enabled management capability, a flag without the file, or reuse of the read token fails startup. The optional read-only onboarding probe has its own independent flag and credential validation; enabling it does not enable policy writes. Provider mTLS identities and the read token never authorize these writes. The management token does not implicitly grant the read role. No Garm/Incus credential belongs in either browser field.

After connecting with the read token, the policy section offers host enabled/disabled mode, global budget, host budget and existing ledger-pool budget. Review a concrete change and an audit reason, then enter the separate management token to apply it. The token input clears on submission; each action requires it again. Cancel clears the review without submitting. Disconnect/page exit removes the form, clears credentials and fences late responses. An interrupted request may already have committed: reconnect and inspect policy/audit rather than assuming cancellation undoes it.

`POST /admin/api/v1/policy` accepts at most 8192 bytes of strict JSON (no unknown/duplicate fields). It requires TLS, the distinct bearer token, JSON media type and same-origin browser requests, with no cookie auth or CORS. Its bounded fields are `revision`, `action`, `target`, optional `budget` or `mode`, and `reason` (1–256 non-control bytes). Actions are `global_budget` (empty target), `host_budget`, `pool_budget`, and `host_mode` (`enabled` or `disabled`). Resource budgets are nonnegative integers no larger than JavaScript's maximum safe integer. The overview supplies `policy_revision` and `management_enabled`.

The revision hashes managed policy, excluding changing health observations. Comparison, policy edit, readiness/fence invalidation and durable audit happen in one `BEGIN IMMEDIATE` transaction, serialized with admission. A stale policy returns 409, without a write. Effective edits close readiness until fresh authoritative reconciliation; a no-op preserves the current fence. Audit records include the management role (not a per-person identity), prior affected value, concrete edit and reason. Do not put credentials or sensitive data in reasons. Existing charges are never released, including when budgets fall below allocation. The recent audit view is bounded to 100 events, not a retention/export policy.

**Disabled is not drained.** Existing idle runners may still receive jobs, and a later mode change does not fence an already committed in-flight claim. Enabling is not immediate admission: it requires fresh reconciliation. These controls do not register hosts/repositories/pools, edit Garm tags/idle/max/priority, alter actual runner placement, stop jobs or retire resources. Pool host eligibility is deliberately not editable because the gateway pins placement at startup. Unknown write outcomes are reported explicitly, never automatically retried.

The disposable browser suite also covers review/cancel, read-token write rejection, actual persisted mode and budget changes, audit/readiness effects, repeated apply and disconnect during an interrupted write. Passing it does not qualify production management, individual operator attribution, rotation or audit retention.

## Existing Garm pool and repository settings

When separately configured, **Load Garm settings** reads exact allowlisted real
Garm objects using a server-held dedicated upstream token. These are not ledger
pool IDs or dynamic-placement controls. The existing read token discovers settings;
the separate browser management token authorizes each reviewed write. Remote
writes require their own additional explicit startup flag. Review only changed
settings, then enter the write token for that one action. Cancel clears the review
without sending it. No secrets are stored in browser storage or build variables.

The console supports future-runner tags, pool priority, maximum and non-decreasing
minimum idle, pool enabled state, and repository round-robin/pack balancing. It
cannot register pools/repositories, choose an unrestricted provider, change actual
runner placement, drain jobs or retire runners. Garm's lack of external atomic
conditional updates is shown prominently. Every mutation traverses the separate
durable intent journal. Pending/unknown writes block new changes even after a
restart; the console has no blind clear/retry or recovery button. Status and the
up to25 recent scoped sanitized operation records remain visible when the upstream service is
unavailable, provided the journal itself can be read. See the full
[configuration, concurrency and recovery boundaries](garm-management.md).

## Backend binding status (schema4 prerequisite)

The host view exposes only `backend_binding_status`: `unbound`,
`bound_observation`, or `legacy_scope_import_required`. A bound observation is an
administered daemon identity observation, not physical-hardware attestation,
whole-host inventory, parent-quota qualification or production readiness. Raw
fingerprints and daemon/server names are not returned in this status field.

A legacy scope banner means a previously charged host is excluded from automatic
binding, even if later cancellation leaves no current charges. Qualified legacy
scope import is a separate workflow and is not implemented. Mode/budget controls
remain distinct; there is no clear/reset/import button. Enabling host mode cannot
erase historical exclusions or qualify backend capacity. See the
[dynamic management design gaps](dynamic-management-design.md).

## Optional read-only onboarding preflight

[Incus onboarding preflight](incus-onboarding-preflight.md) checks only static
private transport references. Discovery uses the read role; an explicit audited
read additionally requires the independent management role and probe opt-in.
The UI never accepts a URL, key or certificate and cannot enroll/activate a
backend or qualify physical capacity. Admission state is unchanged; audit grows.

### Charged capacity breakdown

The existing dashboard's state-count panel is replaced by a read-only charged
resource breakdown. Refresh it separately using the read token. Its
`GET /admin/api/v1/capacity-states` response comes from one ledger transaction,
uses the same allocation calculation as admission, and fails closed if totals
disagree. Linked inventory and reservations are deduplicated using per-resource
maximums. Released history is excluded; a reappearing released instance is
charged as an orphan. Conflicting reservation and inventory states are shown
as unknown, since neither record establishes which state is newer.

These are recorded ledger states, not live job telemetry, measured utilization,
or evidence that an automatic allocator is running. Broker grants are explicitly
unavailable. The view neither changes policy nor releases resources. Its read
timestamp is independent of the overview snapshot; refresh each as required.

### Charged-hold slot-reuse diagnostics

Authenticated `GET /admin/api/v1/slot-reuse-holds` shows charged reservations in
the legacy incarnation ledger. Use the inventory linkage and recorded incarnation
conflict flags to locate the original for reconciliation. A conflict calls for
original-owner readback while the charge stays held. The classifier has no
qualified evidence source in this diagnostic, so its verdict conveys no release
authority. The endpoint returns the complete bounded result or HTTP 503.
Released history is excluded. For guarded dir, use the hold counts and next
action in the [Tier 1 writer's status](guarded-dir-scaling.md).

For a new repository or provider, also complete the [independent writer,
gateway and provisioner approvals](guarded-dir-scaling.md#refresh-gateway-and-host-demand-without-a-restart).
A saved fleet entry alone does not authorize provider requests or extend
the provisioner's local workflow list.
