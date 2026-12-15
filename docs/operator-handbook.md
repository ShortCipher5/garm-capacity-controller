# Operator handbook and CJ commissioning handoff

**First runner versus continued operation.** A green host check cannot establish successor authority. If the original retires and a second job waits, inspect the provisioner reason, then follow [host completion and writer review](successor-handoff.md). Do not reset the original journal.

## Daily investigation and safe continuation

Start with **Read jobs** and **Read capacity** on Overview. **Investigate oldest** retains the exact workflow and attempt while checking the writer refusal and current host constraints. Follow the indicated role to the relevant review. Use **Return to workflow review** to return without committing a policy. A job outside the refreshed window needs another read.

**Job archive** separates observed demand, performance trends and proposals. Select **Observed demand and coverage** to review exclusions. Under **Explain a change in runner hours** compare two equal periods. The failed portion overlaps runner time. Under **Matched profile experiment** inspect a later attempt on the same server and review the runtime threshold and any failure before considering a rollback. No size is applied here.

**Replay recorded routes** compares physical budgets and compatible routes. Exclude the affected site’s hosts together and compare stranded work before assuming additional hardware. **Include observed queue lower bounds** uses first sightings only when exact arrivals are absent. Time spent waiting before observation is unknown. The proposed machine has no current eligibility. Estimated savings, recurring costs and assumed delays belong to the operator.

**Continuity → Shift handoff and recovery changes** exports hashed private references and fixed checklist items. Use the same non-sensitive reference at the second console. Check site binding independently, reload the relevant feeds and compare. Missing and contradictory originals require reconciliation. **Upgrade impact** identifies observations affected by each changed component. The earlier report cannot grant authority or restore a database.

See the [illustrated walkthrough](strategy-review/README.md), [draft recovery and transfer steps](management-983.md) and [optional monitoring inputs](producers-983.md).

## Investigate a waiting or expensive job

1. In **Overview** check the age of the last successful evaluation. Open **Queue** and select the exact repository and job. Compare proposed competitors, the first ranking, held resources and limits with the decision time. Recheck the active writer before intervening.
2. With full fleet read access, open **Job archive** and choose the evidence source. Read the UTC window and load older pages before drawing conclusions. Narrow to the original request to inspect conflicting or late evidence. A filter can itself exclude lifecycle stages.
3. Select a job in the comparison chart. Check allocation, sample coverage and the last independent run under **Measured resources and profile review**. Review any smaller size manually. Compare waiting and displacement under **Replay recorded routes**. The model holds execution duration fixed.
4. Under **Residency and ownership cost** enter each server's amount, period and supplied slots separately. Reconcile unexplained amounts before comparing workflows. In **Incidents** review gaps before acknowledging or handing over. Maintenance can suppress reminders while evidence collection continues.

See [archive setup and recovery](fleet-observations.md), [writer journal configuration](../deploy/fleet-monitor/README.md) and [synthetic examples](daily-review/README.md#integrated-review).

For routine work start on **Overview**. See the [daily workflow, screenshots and evidence limits](fleet-operations-938.md) and the [CJ handoff](fleet-operations-938.md#cj-handoff).

Use **Commissioning** after connecting to the TLS admin listener. The gateway
prepares the installation. The active writer controls admission. Never run
both as owners of the same ledger. A browser draft grants no capacity.

See the [installed sequence and evidence register](commissioning-handoff.md) before issuing a commissioning decision.

## One installation, several repositories

1. In the owning personal account or organization, create a private GitHub.com
   App with repository **Metadata read** only and webhooks off. Install for
   **Only select repositories**. Keep Actions observation and stock GARM
   registration on their own credentials. Follow the [catalog setup](github-repository-catalog.md#configuration-and-custody)
   to pin the App, installation, owner ID and type, RSA public key and CA
   bundle in `admin.github_repository_catalog`. Check the private configuration
   with `capacity-gateway --config "$GATEWAY_CONFIG" --allow-github-repository-catalog --check-config`
   plus required site flags. Enable the same flag on the commissioning gateway.
   This check is local. Every authorized gateway admin reader can see the selected metadata.
2. **Repository catalog → Load repository catalog**. Search and tick multiple
   rows, then **Check and add selected**. Each choice gets a fresh identity,
   archive and disabled check. Inspect blocked entries individually. Compare
   numeric IDs before continuing. Refreshing the catalog or losing access
   clears the working checklist. On a private device, **Save or resume
   onboarding** keeps a seven-day selection reference. Resume, check the
   matches and verify registrations again. Review renamed entries manually. **Export checklist fingerprints** saves a
   private recovery file for the same seven-day period. Import it under
   **Review a private checklist file**. An import reads the authorized catalog
   again and cannot restore native links or management approval.
3. Check stock GARM for the existing repository first. If absent, have the
   GARM administrator register it once using the approved native credential.
   Record the returned UUID. In **Servers → Add an SSH server configuration**
   load the approved setup target and inspect **Stock GARM repository handoff**.
   Select the commissioned UUID. Review and confirm the link or use
   **Check verified repository link**. Check the owner and repository IDs,
   names and native credential. A name match alone cannot establish identity.
   Stock v0.2.2 lacks the immutable registration receipt needed for safe automatic creation.
4. **Servers** also supports inspection of allowlisted connections. For a new
   target, check its approved SSH identity and setup status before requesting
   installation. Inspect before applying any reviewed setup. Load discovery
   profiles, discover the approved connector, verify CPU, RAM and the backing
   storage, leave host reserves and enroll paused. A project quota, root
   filesystem reading and available runner storage answer different questions.
   Resolve missing storage evidence on the host. A zero disk ceiling supplies no protection.
5. **Runner profiles** offers editable small, medium, heavy and custom sizes.
   Review the desired mix for each server. The total for each dimension is
   the sum of count times size. Compare it with the host budget and current
   reservations. Do not add desired counts to reservations that may already
   implement them. Saving a mix replaces shared profile definitions. Existing
   mappings keep their captured revisions. Inspect profile changes separately.
6. Stage a disabled stock pool for each approved repository, server and slot.
   Review the original IDs, approved workflow definitions and exact size.
   On an active writer use **Repositories → Commissioned pools** for approved
   enrollment bundles and outer groups. Use **Scaling groups** for shared
   limits and membership. Where the same console holds verified links and
   saved pools, **Assign selected pools to this draft group** includes only
   those current pools. Across consoles compare UUIDs and choose the matching
   pools explicitly. No browser selection or management token crosses consoles.
7. Set shared CPU, RAM, disk and runner limits, per-size ceilings, repository
   concurrency and pool maxima. Higher priorities go first, with aging for
   waiting work and weighted fairness among equals. Start with equal weights.
   Review changes and save. Load the scaling summary to compare policy,
   upstream settings and retained charges. Review holds in **Commissioning**.
   A group change can require fresh inventory and zero affected charges.
8. Only after authorization, **Load commissioned pools** on the writer.
   Review the exact route, profile, maximum and audit reason. Use **Review
   first-generation capacity → Enable first-generation reservation** or
   **Review pool capacity → Enable pool placements** as offered. Use the
   separate management credential. Verify the audit receipt and reload scopes.
   For first birth the GARM administrator then enables the exact native pool
   with minimum idle zero. The writer checks the enabled pool and approved
   demand again. A configured maximum never guarantees a placement.

**Resume safely.** Reconnect to the same authority, check the original
operation receipt before retrying an uncertain write, reload setup status,
repeat catalog selection and read back existing links, pools, groups and
writer scopes. Discard stale reviews. Never replace an uncertain original.
For a new installation use the [no-prestage procedure](../deploy/guarded-dir/OPERATOR_RUNBOOK.md#start-an-unattended-deployment-with-no-staged-allocations).
An existing active writer uses [fleet expansion](admin-ui.md#expanding-and-contracting-an-active-fleet).

**Membership changes.** Use the account's Installed GitHub Apps → Configure
to add repositories and refresh the catalog. For removal, pause and drain
including registered idle runners, retain authoritative readers, reconcile,
review detachment, check sibling routes and complete native removal before
withdrawing GitHub access. Re-pin replacement installations and keys.
Unexpected loss of access leaves uncertain capacity charged.

## Operating the console

| Surface | Decision and recovery |
| --- | --- |
| Overview | Compare declared ceilings with reservations. Read observed job counts separately. Check the latest waiting decision, exact job, pool, host and time before acting. A queue alone cannot identify the cause. |
| Servers | Inspect connection, freshness, reserves and storage. Check OS history separately from charged runner resources. A stale or unhealthy host requires a fresh trusted reading. |
| Repositories | Inspect verified registration, pool settings and placement receipts. Disabled pools and absent inventory need different corrective actions. |
| Scaling groups | Check parent and child headroom, host eligibility, profile mapping and shared charges. At a binding cap wait for proven retirement or review a budget change. |
| Runner profiles | Compare the theoretical mix with current reservations. Only the writer can decide usable capacity against all constraints at admission. |
| Jobs | Load a timing snapshot. Inspect the exact attempt, steps and assignment. Confirm current GitHub status separately when the snapshot is old. |
| Analytics | Filter by UTC observation date, repository, workflow, IDs, server and size. Rank by cumulative runner time or P95 execution and queue delay. Export filtered job detail as JSON. Preserve the file privately, since browser expiry cannot revoke a download. |
| Settings | Tune local warning thresholds. These preferences cannot authorize writes or change placement. |

Workflow comparisons count distinct observed runs, retries and jobs within
bounded detail. Parallel execution contributes runner time independently.
Only endpoint measurements enter queue percentiles. Failure and cancellation
use known job outcomes and exclude unknowns. Compare measured CPU with
assigned CPU over covered intervals. Inspect RAM, disk and profile revision
on the original assignment before right-sizing. Missing data stays unknown.
Whole-server history exports the displayed observation window. Slot-minutes
interpolate adjacent runner readings at most three minutes apart. They
estimate fleet use on that server, never individual provisioning latency
or exact idle duration. Exact durations need paired per-runner lifecycle
timestamps absent from this read model. Authenticated JUnit ingestion
remains separately deferred under [#268](https://github.com/ShortCipher5/garm-capacity-controller/issues/268).

### Checking a capacity proposal

Choose **Check saved capacity** under Commissioning. This uses the same authenticated read as the limits panel. Filter rows by name, ID, type or state. Check the timestamp and compare the writer generation and policy revision. If either changes, reload the overview, saved capacity and commissioned pools. A recorded route status permits review only.

Open **Preview capacity by runner profile** and choose a saved size, server and shared group. The minimum whole-runner count across selected CPU, RAM, runner and bounded disk limits gives the theoretical maximum. Remaining capacity deducts charges first. A four-slot server carrying three equal allocations has at most one such slot left, even with spare fleet CPU. A full shared group reduces that estimate to zero. Verify reserves on the server and use Runner profiles for a mixed workload.

The estimate cannot establish physical availability. Verify the exact commissioned slot, current health, pool and repository caps, workflow eligibility and signed inventory. Check job counts independently. A held, idle or prepared slot can carry a charge without a running job.

### Reading the two additional workload measures

**Provisioning phase P95** measures the interval between the original create and start authorizations recorded on the same writer. A missing, reversed, repeated or future pair contributes no sample. This excludes queue delay, boot and registration. The JSON field `create_to_start_claim_ns` is a decimal string where available.

**Reserved core time** sums execution duration multiplied by assigned millicores divided by 1,000. For example, a two-core assignment lasting 60 seconds adds 120 core-seconds. Measured CPU uses observed intervals separately. Check the contributing job counts and original profile before changing a size.

## What the source proves

The [stock maximum preview](stock-scaling-release-boundary.md) is advisory.
The following trace covers the separate, default-off guarded DIR candidate.
The [integration record](product-integration-919.md) covers #917, #919,
#926 and #927. [#937](https://github.com/ShortCipher5/garm-capacity-controller/pull/937)
permits prospective startup, with the actual generation still requiring proof.
Commit `312dd60e` connects verified selections to draft groups.

| Transition | Implementation |
| --- | --- |
| GitHub queues a workflow, GARM exposes demand | [Scoped demand](../internal/garmapi/demand.go#L248), [approved queued work](../internal/laneprovision/demand_garm_linux.go#L67) |
| Choose fitting work and reserve before effects | [Lane selection](../internal/brokerinput/lane_selection_linux.go#L17), [writer review](../internal/tier1writer/guarded_dir_lane_reserve_linux.go#L270), [SQLite reservation](../internal/admission/guarded_dir_lane_reservation_linux.go#L205) |
| Provision a generation and attach the proven route | [Durable host sequence](../internal/laneprovision/lane_linux.go#L187), [birth](../internal/nativeapi/guarded_dir_birth_linux.go#L52), [attachment](../internal/tier1writer/guarded_dir_lane_attach_linux.go#L340) |
| Stock provider creates and starts, runner registers, GitHub assigns and executes | [Grant, profile and bootstrap checks](../internal/tier1writer/guarded_dir_provider_linux.go#L103), [original owner](../internal/tier1writer/guarded_dir_owner_service_linux.go#L32), [registration](../internal/garmapi/running_registration.go#L75), [assignment reader](../internal/tier1writer/site_assignments_linux.go#L41) |
| Completion, stock delete, retirement and successor | [Provider lifecycle](../internal/tier1writer/guarded_dir_provider_lifecycle_linux.go#L132), [retirement](../internal/tier1writer/guarded_dir_linux.go#L882), [independent evidence and single release](../internal/admission/guarded_dir_release_linux.go#L103), [next demand](../internal/laneprovision/prod_linux.go#L617) |

[Two-repository provider turnover](../internal/tier1writer/guarded_dir_allocator_turnover_linux_test.go#L17)
and [two-host first birth and turnover](../internal/tier1writer/unattended_turnover_linux_test.go#L170)
exercise local fixtures. Completion, an absent list row, a timeout or restart
alone cannot release capacity. The latter test checks a blocked successor,
repeat release and sealing of the original. Neither test runs real GitHub jobs.

## CJ's remaining installed decisions

The [last #907 checkpoint](https://github.com/ShortCipher5/garm-capacity-controller/issues/907#issuecomment-7692820284)
postdates closure. It records two disposable hosts with image and role
artifacts, isolated peer connectivity and test-role TLS. It explicitly records
no workflow execution. Use [#948](https://github.com/ShortCipher5/garm-capacity-controller/issues/948) for outstanding installed DIR evidence.
Use existing evidence where valid and coordinate with the current site operator.

1. Confirm [#904](https://github.com/ShortCipher5/garm-capacity-controller/issues/904)
   authority, exact revision, independent identities, pins, image provenance,
   credential custody, protected readers, original checkpoints and approved
   evidence destination. Check installation, upgrade, readiness import and
   rejection of mismatches. Preserve pending work and the existing writer.
2. Confirm both host boots, inventory, repository registrations and disabled
   pools. Capture the [baseline and installed cases](../deploy/guarded-dir/OPERATOR_RUNBOOK.md#commission-and-capture-baseline).
   Check first birth and A1 → B → A2 under one shared slot without staged
   replacements. Retain exact attempts, registrations, original receipts,
   physical create/start, completion, retirement and one release per original.
3. Separately verify concurrent mixed sizes with independent commissioned
   slots, shared limits, headroom, competing demand and held siblings. Default
   DIR permits one live allocation per host. Test cold versus eligible
   unregistered preparation (0 or 1, fully charged). Keep registered idle zero
   on guarded routes. Test registered idle only on [eligible stock routes](stock-idle-eligibility.md).
4. Check observed resource attribution, coverage, expiry, revocation and
   monitor rotation. Verify loss of acknowledgement, restart, withdrawal,
   drain, detach, stale proof and rollback with unresolved resources charged.
   Use a consistent SQLite backup and disabled restore rehearsal. Keep ZFS
   disabled pending its separate [#892](https://github.com/ShortCipher5/garm-capacity-controller/issues/892) decision.
5. Obtain independent review and the owner's [#53 production decision](https://github.com/ShortCipher5/garm-capacity-controller/issues/53)
   for the revision, old-writer fencing, staged rollout, monitoring, stop
   conditions and rollback. Nothing in this handbook authorizes activation.

## Interface review

[Chromium fixture](../web/e2e/operator-review.spec.js) with two synthetic
servers and three catalog entries. These captures contain no site evidence.

| View | Before | After |
| --- | --- | --- |
| Overview | [Desktop](operator-review/before-overview-1440.png) | [Desktop](operator-review/after-overview-1440.png) |
| Servers | [Mobile](operator-review/before-servers-390.png) | [Mobile](operator-review/after-servers-390.png) |
| Repository catalog | [Desktop](operator-review/before-github-repository-catalog-1440.png) | [Desktop](operator-review/after-github-repository-catalog-1440.png) |
| Commissioning and reports | New views | [Commissioning](operator-review/after-commissioning-1440.png) · [Analytics](operator-review/after-analytics-1440.png) |


### Integrated console walkthrough

These local GET-only fixtures use three servers, three repositories, twelve jobs and two original assignment intervals. The before images were captured on `312dd60e`. The after images include the later `332b3278` console and the additional capacity and timing checks.

| Screen | Before | After |
| --- | --- | --- |
| Fleet | [Overview](operator-evidence/before-overview.png) | [Overview](operator-evidence/after-overview.png) · [Mobile](operator-evidence/after-mobile.png) |
| Setup | [Catalog](operator-evidence/before-repositories.png) | [Catalog](operator-evidence/after-repositories.png) · [Readiness](operator-evidence/after-readiness.png) · [Preview](operator-evidence/after-preview.png) · [Writer](operator-evidence/after-activation.png) |
| Jobs | [Timing](operator-evidence/before-jobs.png) | [Timing](operator-evidence/after-jobs.png) · [Comparisons](operator-evidence/after-analytics.png) |

To reproduce, build in `web`, start the disposable `go run ./e2e/server` from that directory and run `node e2e/operator-walkthrough.mjs` with local Chromium. The [walkthrough](../web/e2e/operator-walkthrough.mjs) checks the preview, exported job count, exact provisioning intervals, writer readback and mobile width. Reserve `--before` for the original bundle.

## Reviewing fleet activity

Use **Overview** to read job activity, saved capacity and server metrics independently. Select a waiting job and open **Check current constraints**. A recorded decision can predate the current policy. When comparing policy drafts, freeze the current queue. Only the latest refusal for an unambiguous waiting job enters replay. Release the snapshot and verify current limits before making a change.

Under **Repository capacity**, save a named view for one group, repository, server or profile. These private-browser preferences store aliases and fingerprints. They filter the current route list only. Recheck all affected routes in the withdrawal preview. Historical assignments keep their original identities.

**Servers** supports inspection, new setup and existing-host review. Save only the intended connection and step. After resuming, inspect the approved connection again. A monitoring receipt cannot grant capacity. In **Continuity**, use the same non-sensitive alias on both independently authenticated consoles to check a pool reference. The fingerprint includes the alias, registered repository, pool and profile binding. Verify the site and role independently. For withdrawal, compare prior routes to fresh inventory and retain unknown originals. Confirm native cleanup separately even when the route has disappeared.

Server, withdrawal and rollout plans are opt-in and local to this browser and origin. Each save replaces that plan type. The passphrase protects the stored record and cannot be recovered here. Resume checks its seven-day expiry. Discard after use. Keep the browser profile private. The separate GitHub checklist stores identity fingerprints and requires another catalog read and review. None of these mechanisms restores authorization.

### Optional writer incident history

The [standalone monitor](fleet-operations-938.md#independent-monitoring) can still watch an older installation. A writer built with this change can instead evaluate the attached overview and timing feeds internally. Use one incident history per operational scope. These journals do not synchronize.

On a separately authorized new setup, an operator can add the following member inside the existing `fleet_dashboard` configuration. The absolute directory must already exist, be dedicated to this one writer, private to its service account and writable. Leave the member absent to keep the evaluator off.

```json
{
  "incidents": {
    "directory": "/var/lib/garm-capacity/incidents",
    "queue_seconds": 300,
    "free_percent": 10
  }
}
```

Example thresholds need local review under #939. At the configured interval (default one minute) the writer checks authority, host availability, freshness, resource limits, held slots, runner filesystem bytes and inodes, delayed jobs and repeated failed allocations. Two distinct failed reservation identities observed within 15 minutes count as repeated failures. Polling can miss transitions between reads. A failed allocation alone cannot identify the failing provisioning step. A missing reading is unknown. Inspect the last evaluation time, refresh on reconnect and verify instrumentation before clearing an underlying fault. The disk estimate requires three declining readings with gaps no larger than three minutes. It is conditional on the current loss rate continuing.

The local `incidents.json` file holds the last 128 occurrences plus outstanding ones and up to 4,096 recent storage samples. The dashboard bounds incident rows at 256 and drops sample detail first when necessary to preserve overview availability. Review the private file locally for older outstanding rows. It contains sensitive operational history and handoff text. Keep it separate from ledger backups. The site lineage must match. Never edit an active journal.

Use the writer's existing operator certificate and management token to acknowledge an incident. A handoff is limited to 160 bytes. Avoid private information. A temporary mute expires within 24 hours and leaves risk visible. Refresh after a revision conflict. Opening, recovery and recurrence remain local records. No external dispatch, cleanup, grant, release or recovery occurs.

### Reading job evidence

The writer joins original audit entries by request identity in one read transaction. Each endpoint must occur exactly once, in sequence, within the reporting window and in clock order. Bootstrap precedes start authorization. Recorded assignment may lag execution. Intervals can overlap and must not be added. Missing boot or registration measurements stay blank. In **Job stages and resource evidence**, review the exact job, group primary attempts separately and enter a verified workflow revision, logical job and matrix leg together. The optional peak check holds out a later independent run, needs five prior runs and adds a 20 percent margin. CPU coverage below 90 percent or incomplete gauges suppress it. Sample peaks cannot exclude short bursts. Keep the existing risk checks and independent review for any profile change.

Cost allocation uses explicit monthly assumptions. Optional prepared, held, failed and unused slot hours must exclude executions and each other. Blank categories stay unknown. The same host supply bounds the total. Compare the worst wait in every repository before reserving a spare or considering new hardware. See the [issue ledger and installed boundary](roadmap-938.md).

### Investigate workload pressure

In the historical job review expand **Where time and memory go**. Rank repositories, recorded scaling groups, servers or individual workflow revisions by paired execution hours, P95 arrival-to-start delay or peak sampled memory. Select the job number to inspect the observation behind the ranking. The hours link opens the longest measured execution. A parenthesized count is the number of jobs contributing to that column. Compare it to the job total before drawing conclusions, particularly in partial archives. Queue delay includes startup. A memory maximum from sparse sampling can miss a larger peak. Use the matched profile experiment before considering a change.

## Shared servers and CPU allowances · #1031

1. Keep physical headroom in **Servers → Reserved server headroom**. Set a host runner ceiling and review the shared group's resource and profile limits. The existing informational CPU cap does not activate the rolling policy.
2. Before attaching an allowance, coordinate compatible inventory helpers, gateway, writer, controller and policy clients. Configure [signed server history](admin-ui.md#signed-server-history) on the authority making admissions. Set `GARM_HOST_METRICS_COUNTERS=1` in the restricted helper's approved launch environment. Keep the signing key and pin separate from management. Allow at least two retention days for a 24-hour rule. Observe counters for the longest window plus stabilization, or the burst duration if longer.
3. In **Servers → Ledger policy management → Shared server resource policy**, select the target. Start blank or copy another server's values. Copies are independent. Enter up to eight unique windows, each 5–1440 minutes. For example, `5=95, 15=80, 180=50` permits 90 full-host minutes over the last three hours, subject to both shorter ceilings. Zero or blank disables optional fields. Enter quota in millicores only when the actual hosting limit is known. Root free space and inodes are distinct from runner backing storage.
4. Choose optional thresholds. At 85% warning the three-hour rule flags 76.5 consumed minutes. A 5% unused margin stops new work at 85.5 minutes. The instant threshold uses the latest short CPU reading. Preferred CPU uses uninterrupted counter intervals at or above target and holds after the burst allowance. A zero burst holds immediately. Any binding limit or missing required reading holds this destination. Rolling recovery needs every window strictly below its admission threshold throughout the stabilization period. No new approval is needed for normal recovery.
5. Review the proposed effective allowances, supply an audit reason and use the existing authorized save. Check the refreshed server and the active writer receipt. If an outcome is uncertain, recover the original operation before trying another write. Removal requires a separate policy review. Neither removal nor recovery releases outstanding resources.
6. In **Scaling groups**, review **Queued job placement**. The opt-in `preserve_sole_fits` rule prefers equivalent destinations that strand fewer sole-fit candidates, then avoids a server reporting CPU warnings when the impact is equal. It does not preempt jobs or substitute another image outside the eligible routes. The default retains the prior ordering. A hard hold blocks new claims regardless of strategy. Check the recorded candidate reasons and current server status separately.

The rolling calculation uses successive signed Linux tick deltas. Default non-idle accounting includes wait and steal. Executing-only accounting excludes both but includes kernel and interrupt time. Both are normalized by online CPU count and the smaller of online capacity and declared quota. Each disjoint interval contributes its elapsed milliseconds at the observed rate rounded upward to a basis point. The oldest partial interval assumes uniform consumption inside that sample. Window averages end at the last sample. Remaining time uses full-host seconds. Forecasts project the latest interval while older usage expires and do not authorize admission. A changed binding, boot, capacity, reset, time reversal or gap over 150 seconds can require fresh continuous history. The same SQLite history survives a writer restart.

**Choose protection deliberately.** Observe and warn leave CPU admission unchanged. Restrict holds new work when limits bind. Redirect additionally prefers compatible alternatives during warnings and avoids preparing new capacity there. Legacy mode follows the saved placement setting. Enforcement requires the [dedicated runner CPU service](../deploy/runner-cpu/README.md) and fresh inventory readback of the same policy. It cannot guarantee a whole-host contract. A management edit does not start or stop this service. Changing its approved policy is a separate host operation. An unsupported host must not rely on CPU enforcement.

**Runner limits.** Set the runner count in the server budget. In the resource policy set the heavy threshold in requested millicores and the heavy ceiling together. For example, a six-runner server with a 3000 mCPU threshold and ceiling two accepts at most two such runners across groups. This physical cap also applies in monitoring modes. Lowering a limit can delay future work while retained originals finish. It does not reclaim existing runners.

**Investigate restrictions.** In Overview compare current CPU with window averages. Under Servers inspect quota readback, managed usage, remaining accounted load, wait and steal. The quota is a maximum per CPU bandwidth period. An increase in throttled time is stronger evidence of contention than a reduced setting alone. Server history preserves sampled quota, preferred target and the most consumed window with its actual duration. Compare durations before comparing averages. A time gap is unknown. The service samples independently of the dashboard, so an incident can miss a short control interval. Workload incidents count only observed intervals wholly inside execution. Aggregate contention alone does not establish the cause of an individual slowdown.

## Investigating unusual runs

With the [archive producer](producers-983.md) and incident monitor configured, the writer can opt into `anomaly_percent` under `fleet_dashboard.incidents` (10–200, zero or omitted disables it). Start with a reviewed threshold such as 30. Check job identity, median, P95, sample count and placement before assigning a cause. At least five comparable earlier successful first attempts from distinct runs are needed for duration comparisons. A 30-day scan over 8,192 events withholds writer comparisons and reports the gap. Peak comparisons also require distributed samples. A very fast build can be a cache hit or a skipped step. Review logs before changing the template. A different prior placement gives limited confidence. Local history comparisons can be used without enabling writer alerts.

For this candidate the new policy fields use existing ledger JSON and minute history. No additional schema migration is required for #1031. Preserve the broader [archive upgrade requirements](fleet-observations.md). During an approved upgrade pause claims, retain a consistent SQLite backup plus separate host journals, restart compatible components and refresh inventory before resuming. Before downgrade, keep admission paused and review removal of optional settings with the compatible writer. Older binaries may reject or ignore them. Never roll back by replacing live obligations with an earlier snapshot.

### Reading guarded DIR CPU coverage

On a shared server, select **Shared host · prefer equivalent dedicated capacity first** to preserve shared bandwidth when the broker can use an equivalent dedicated route. Review the resulting policy digest with the host custodian. Changes affect future awards. Existing jobs keep their original identity and charge.

Expand CPU readback to see the enrolled DIR slices and permitted pools. A service boundary alone cannot establish DIR coverage. The displayed mCPU shares include capsule overhead and apply at the last verified sample. Check the runner's own observations for throttling. Missing observations leave usage unknown. When a protected pool has no covered route, check signed inventory freshness, boot and inode pins, the effective policy and the exact pool enrollment before changing limits. Keep unresolved resources charged. Follow [DIR activation and recovery](../deploy/runner-cpu/README.md#alternative-for-guarded-dir-capsules) for host-side work.

In observation history expand **Workflow labels and runner profile suggestions**. Each job contributes its latest loaded stock planning decision. Compare requested labels, workflow revision and past eligible destinations with the current template and approval. Check measured use before resizing. Missing routes can reflect a temporary hold. This view does not approve a template or change a workflow.

### Add a server and resume from evidence

1. In **Servers → Add server** use the commissioning gateway for the separately pinned inventory and setup connections. On the active writer use **Prepare a server** to open that gateway. Inspect hardware and the current Incus installation. Subtract operating reserves and existing commitments, then compare profile fits against the verified runner storage pool. The SSH root disk total alone is insufficient.
2. Review the supported Debian 13 recipe and exact destination with the infrastructure administrator. Preserve existing installations. Approve only the proposed supported changes. For a pending installation, enter the separate setup credential and choose **Follow installation receipt**. This reads the local journal for up to two minutes. It stops on target, pin, recipe or review mismatch. Closing the browser leaves installation ownership with the gateway. Reload targets to resume. An unknown outcome is never retried automatically.
3. After verified completion inspect again and confirm the authenticated connector. Continue to discovery, review the paused enrollment and record it once. A lost enrollment response requires checking the original receipt. The host owner supplies independent identity, storage, networking, custody, monitor and standing authority evidence. Use [the installation checklist](../deploy/guarded-dir/INSTALL_HANDOFF.md) and [successor handoff](successor-handoff.md).
4. Select the enrolled server in **Server setup progress**. Follow read-only lifecycle checks to see the first current blocker. Confirm the commissioned profile, monitor, resources and any [CPU enrollment](../deploy/runner-cpu/README.md). Recheck the policy revision after a change. Choose repository workflows and compatible disabled stock pools, review shared group membership, weights, maximums and reserves, then explicitly authorize eligible capacity. Enabled mode alone cannot prove an eligible execution path.
5. For maintenance, drain first. Check idle registrations, unused grants and outstanding ownership on every route. Preserve uncertain charges and verify physical retirement before removing membership. Enroll a replacement under its own identity and review its budgets and profiles separately.

In the CPU details, **borrowed** and **lent** compare the latest quota with the weighted share including the minimum. **Unused** compares the last interval's observed consumption with its prior quota. These numbers include capsule overhead. Check job counters before drawing conclusions about one repository. No measured interval means usage is unavailable.

### Follow the same server from inspection to preparation

The inventory connection and setup administrator have separate credentials. Verify the pin independently. Continue from SSH inspection to Incus preparation and load the setup targets. The gateway can suggest a destination only when one address, port and host key match. Confirm the actual recipe, destination, administrator key and connector. If the target changed, reload the inventory and review the new proposal. The pairing is a navigation aid and grants no permission.

**Follow installation receipt** distinguishes applying the recipe from checking the private connector. Live phases disappear on restart. The journal remains authoritative for accepted attempts. Reopen status before retrying, even if a response disappeared. For an unresolved enrollment use **Check original enrollment receipt**. If that record cannot be read, ask the infrastructure administrator to reconcile the original operation before clearing local reviews. Continue through paused enrollment and **Server setup progress** above. Keep Ubuntu administrator-managed and keep ZFS qualification separate.

### Investigate consumption and delayed jobs

1. From Overview open **Compare measured usage**. In the archive choose operational or synthetic evidence. Compare 24 hours, seven days or 30 days. Check the retained interval and evictions. The fleet calculation ignores the event form's filters. Select a repository, workflow, group or host row to load that exact scope and time range. Load older pages before comparing baselines.
2. Coverage counts distinct repository and job identities with usable CPU counter deltas. It does not measure continuous observation of every execution. Mean mCPU divides those deltas by observed job seconds. Percent shares cover measured jobs only. Compare host wall-time coverage before comparing totals. Host CPU includes other services and guest overhead. Only complete job spans inside continuous signed host coverage reduce the residual. A negative residual flags inconsistent counters. Managed quota usage overlaps job CPU and has separate coverage. Never allocate the residual to repositories by weight.
3. Follow **Inspect** on a workload incident to the exact original. Choose **Compare with 30 days of repository history** to load the original alongside prior runs. Use **Inspect only this job** to return to its events. Check execution, waiting, registration, cleanup and verified release separately. Waiting may overlap startup. Prepared standby can span registration and is excluded from latency comparisons. A fast success merits checking skipped work. Guest throttle increases or coincident host restrictions warrant investigation and do not prove causality.
4. Inspect individual samples and profile fit before reviewing a policy change. Verify the held-out run and missing evidence. Review the applicable profile and route with a management credential. No alert resizes a runner.
5. During CPU policy review expand **Try a sustained workload**. Enter online CPU, background and existing load, and expected CPU per additional job. The narrowest full-window target after the reserve, preferred target or instantaneous threshold determines the estimate. The preview stays strictly below the trigger. Bursts, stabilization, outstanding charges, heavy limits and live admission remain separate. Check the host service readback for actual enforcement.
