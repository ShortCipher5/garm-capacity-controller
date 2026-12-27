# Everyday fleet operations

The [integrated review](daily-review/README.md#integrated-review) adds planner candidates, retained lifecycle events, measurement coverage and closed residency costs. Follow the [current operator workflow](operator-handbook.md#investigate-a-waiting-or-expensive-job) and [upgrade notes](fleet-observations.md).

Follow-up review of the writer journal, queue matching, history intervals and resumable plans is in [the issue ledger](roadmap-938.md). The operator handbook covers the opt-in writer configuration. The standalone monitor remains available.

Use a private browser. The gateway manages setup. The active writer owns placements. Confirm the console role and revision before acting. See the [operator handbook](operator-handbook.md) for GitHub App setup, Incus enrollment, limits and activation.

## Follow a delayed job

Choose **Investigate oldest** or **Investigate job** on a queued row. Check
the attempt, decision time and recorded route before following the role
link. Use **Return to workflow review** and **Return to filtered queue**
to keep the current phase. If the original disappears, refresh the feeds
and reconcile the original separately. In Continuity, export selected items
for a private comparison on an independently authenticated console. Read the
[synthetic timing and keyboard review](console-review/interactive.md) for
the scope of this workflow.

## Start a shift

1. On **Overview** choose **Refresh fleet** to read the overview, job snapshot, capacity and server metrics together. Individual reads remain available. Choose one, two or five minutes for automatic overview updates and opt in separately to include job and server reads. Job refresh resets in-memory history controls. Save useful filters first. The sources refresh independently. Check observation times and coverage. A missing feed cannot establish an empty queue. The longest reported wait can be a lower bound.
2. Look at the oldest waiting job. Compare its repository, workflow and job with the recorded decision and timestamp. Without a unique match, check workflow eligibility, the native pool and policy directly. Review **Jobs** for the exact attempt. A previous refusal may already be resolved.
3. Compare connected hosts with pressure and holds. The health check counts responsive hosts even under load. Open **Storage and reserves** for the budget, charges, filesystem bytes and inodes. A configured budget can differ from detected hardware. Root usage and runner filesystem usage cover different storage.
4. Read each repository's fit independently. Two routes can use the same headroom. Never sum them. Only a fresh writer admission can allocate a slot. Use **Maintenance and repository removal preview** to exclude hosts and review affected assignments before following the [drain and removal procedure](operator-handbook.md#one-installation-several-repositories). An alternative route may lack workflow approval.
5. In **Scaling groups**, load matching limits and use **Preview queue order and capacity**. Try a changed priority or cap. The preview ranks up to 64 reported or hypothetical requests against fixed charges. Check **Check concurrent edits** before saving. Compare original, draft and current values. Copy selected scalar edits into the current revision, review membership separately and recheck the draft. After a confirmed policy conflict compare the latest revision and reapply selected scalar edits. After an uncertain save verify the original result and reload. Never repeat a submission blindly.
6. In **Continuity**, remember a baseline before refreshing. Compare prerequisites and verify any missing scopes. Keep site aliases non-sensitive. Rollout notes and recovery inventory are unsigned operator references. A disabled restore needs a consistent SQLite snapshot, independent verification and writer fencing. No report authorizes recovery.

## Private history and planning

On **Analytics**, use **Personal history views** for up to 12 named filters. Dates and aliases are stored locally. Repository, workflow, server and size filters use fingerprints. A saved checklist lasts seven days and expires on read. These preferences survive disconnect, are shared with other users of the same browser origin and can reveal choices by guessing identifiers. Use non-sensitive aliases. Delete saved items or clear site data when leaving a shared device. Exports need separate private custody.

Compare jobs with matching source, repository, workflow, run, attempt and job. Provisioning measures create authorization to start authorization only. Check CPU coverage, sampled RAM and disk peaks against assigned resources. Blank values are unknown. Hourly rows reflect completions or observations, not a continuous arrival census. Compare equivalent weekdays and include missing periods in the decision.

**Compare recurring maintenance windows** starts with a UTC hour in the coming week. Enter the slots remaining after every planned withdrawal. Compare three consecutive hours against the same UTC hours over the last four weeks, checking displayed local offsets around clock changes. The median of the first three peaks is checked against the fourth. A 1/1/1/3 fixture underestimates the burst by two slots. A flat 1/1/1/1 has zero error. Missing weeks suppress the estimate. Observed overlap is a lower bound and cannot justify a purchase. Export the comparison alongside the host impact report.

**Estimate monthly host cost** uses 30 days of continuous supply. Enter the cost, three-letter currency and slot or vCPU count for one host. A 300-unit one-slot host contributes 10 units to a single observed 24-hour assignment. The remaining 290 units stay unattributed. CPU and assigned vCPU are alternative bases. Never sum them. Filtered work, missing measurements and time outside execution are excluded. Spend per success uses the entire host amount divided by included successes.

With slot pricing, **Compare capacity investments** replays up to 500 completed jobs of one profile with exact queue endpoints. Enter interchangeable job slots after reserves. A second identical server costs the same again and changes nothing unless you explicitly assume eligibility. Compare repository tails as well as medians. Freeing idle capacity requires an actual eligible spare. Faster execution is a sensitivity assumption. Skipped, unserved and missing jobs can change the result.

For **Cold start and standby sensitivity**, compare one mode at a time. For example, 90 seconds cold versus 30 seconds ready saves 60 seconds per hit. With 600 seconds reserved, ten hits match that time. Two hits save 120 seconds and twelve save 720. These illustrative inputs say nothing about lost sibling placements or site performance. Keep zero preparation when evidence is insufficient. Guarded minimum registered idle remains zero.

### Inspect one job

In **Analytics → Job evidence and resource trends**, select repository, workflow, original group, profile revision or server. Choose measured CPU seconds, memory, storage, execution or queue time. Select a bar or exact attempt to review observations. Time order is by completion or last observation. Each bar represents one job. Missing measurements are excluded and counted separately. The chart can show more than one workflow revision or matrix leg. Do not treat it as a comparable sizing cohort.

The [history reader](../internal/admission/guarded_dir_history_linux.go) matches immutable originals and the [admin projection](../internal/adminview/ci_health_writer_history_linux.go) requires current workflow authorization. The new dashboard explicitly requests the optional timeline. Older clients retain their previous representation. Keep the browser bundle, admin reader and writer revision together when upgrading through the normal release process.

| Evidence | Interpretation |
| --- | --- |
| Queue | The job queue timestamp is used only when supplied. A first queued sighting is a lower bound. The workflow arrival time cannot be recovered from job creation. Exact queue endpoints on a retained assignment require matching job and start evidence. |
| Admission | An original lane reservation appears only when the recorded repository, workflow, numeric job, host, group, controller, pool and allocation request match. The actual placement can differ from the job that prompted a reservation. |
| Creation and start | Writer authorization times measure decisions. For new originals the first accepted pre-start and started identity reports record that creation and process start were observed. Generic historical audit entries and retries cannot reconstruct those times. A started process does not establish guest boot completion. |
| Registration and assignment | The stock registration observation can precede boot. The original assignment observation can arrive after execution starts or even at completion. Neither establishes time to online readiness. |
| Execution and counters | Start and completion belong to the exact GitHub attempt. Compare sampled CPU time, RAM gauges and disk usage against the immutable assignment. Incomplete windows and external work can understate use. Assignment profile revision is distinct from workflow revision. |
| Cleanup and release | Delete authorization is separate from the signed process retirement statement, accepted deletion and matched committed release. Release requires the original release record, digest and audit timestamp. A missing row, timeout, completion or retirement alone cannot prove a refund. These observations do not time every guest cleanup step. |

### Replay historical workloads

**Replay mixed workloads** uses up to 128 completed, matched assignments from a chosen original host. Select comparable jobs first. The reference uses today's configured budget as an explicit scenario, without joining current repository membership into history. It starts empty unless you deduct current charges for the entire simulation. Zero or unknown disk budgets give no result. By default exact queue intervals reconstruct arrivals. Opting into first sightings can understate waits.

Compare preferred repository order, concurrency and shared ceilings, recorded profile sizes, cold latency, one compatible spare and an optional equally budgeted second server. A second host still needs shared headroom. A standing spare reserves its full size even between jobs. The idle option only models an independently eligible stock pool. Guarded registered idle remains zero. Changes in execution speed, hidden queues, complex routes and release delays are outside the model. Utilization divides modeled execution time by slot supply over the simulated interval. Unserved counts describe the selected trace only. Monthly costs assume equally priced hosts.

The peak review partitions the selected original size chronologically, using the first 70 percent and a later holdout. Failed or saturated jobs and missing counter coverage are reported separately. A clean sample cannot justify shrinking an unknown revision or matrix mix. Use the verified sizing cohort and check the actual resource limits independently.

## Independent monitoring

Follow the [supervised installation, health and acknowledgement guide](../deploy/fleet-monitor/README.md) for the optional systemd unit, rolling failure counts and private reports. The [monitor](../scripts/fleet-monitor.mjs) is optional and disabled by default. It runs separately from the browser with Node 22.23 and built-in SQLite. It reads the loopback TLS admin API only. It never opens the controller database. No notification transport is configured.

For a separately authorized setup, use one private directory and configuration per site. Set CONFIG to the owner-only JSON file path. Supply origin (canonical loopback HTTPS origin without a trailing slash), readFile (path to the separate read credential) and caFile (path to the trusted CA). Both files must also be owner-only. The optional thresholds object accepts positive integers. Defaults are pressure 90 percent, queueMinutes 30, staleSeconds 180, heldSlots 1, failedSlots 2, failedOperations 2, failureMinutes 30 and retiringMinutes 15. Browser settings are independent.

```sh
umask 077
node scripts/fleet-monitor.mjs preview "$CONFIG"
node scripts/fleet-monitor.mjs once "$CONFIG"
node scripts/fleet-monitor.mjs watch "$CONFIG"
```

Preview reads without writing. Once records one pass. Watch repeats a minute after each pass, so run one supervised instance. Monitor process uptime separately. A collection gap over three minutes becomes visible on resumption. Verify the monitor rule after setup. An unreadable endpoint produces an incident. Keep the adjacent origin-specific SQLite journal and exports private. Plan space for the journal since transitions accumulate.

```sh
node scripts/fleet-monitor.mjs report "$CONFIG" > incidents.json
node scripts/fleet-monitor.mjs ack "$CONFIG" "$INCIDENT_ID" "$OPERATOR_ALIAS" 30
```

Use **Continuity → Local incident journal** to inspect the report. Ack accepts a non-sensitive alias and 0–1440 mute minutes. Zero acknowledges without muting. The latest 200 transitions include local delivery preview flags. The report includes all open incidents and recent history. Missing evidence cannot close an incident. Muting does not stop recording or alter placement.

## Roadmap reconciliation

This register continues cee2c4c6 and merged #980. [#938](https://github.com/ShortCipher5/garm-capacity-controller/issues/938) tracks the product. [#939](https://github.com/ShortCipher5/garm-capacity-controller/issues/939) remains the owner decision register. The examples and thresholds here do not resolve G01–G11 or change installed defaults.

| Parent and work | Accessible source and local evidence | Remaining boundary |
| --- | --- | --- |
| #940 · #948–951 | [Lifecycle trace](operator-handbook.md#what-the-source-proves), [readiness checks](../web/src/continuity.js), [turnover fixtures](../internal/tier1writer/unattended_turnover_linux_test.go). Local replay preserved original reservations after changed demand and lost attach replies. Concurrent siblings kept their charges. Mixed slots transferred exact charges. | Readiness compares one console's evidence. It cannot attest a release or prove actual turnover, mixed concurrency or prepared operation. |
| #941 · #952–955 | [Queue replay](../web/src/policy-scenario.js), [waiting reasons](../web/src/daily.jsx), [local regression](../web/src/operations.test.js). With 16 smaller requests a fitting heavy request advances at 1800 seconds and remains ahead at 1801. Smaller work wins at 1799. A binding resource ceiling still blocks it. | Fixed candidates only. No authoritative all-route simulation or automatic attribution of displaced jobs. Standby uses entered latency assumptions. |
| #942 · #956–959 and #268 | [Job joins](../web/src/comparisons.js), [attempt report](../web/src/resource-report.jsx), [sizing cohorts](../web/src/ci-health-sizing.jsx). Compare measured CPU, RAM, storage and assignment sizes. Use cohort samples, risk and freshness before choosing a size. | The comparison feed lacks verified workflow revision, leg and historical group for every job. No imputation from current membership. Guest readiness, complete cleanup timing and counterfactual execution on a different size remain unmeasured. |
| #943 · #960–963 | [Rules and journal](../scripts/fleet-monitor.mjs), [restart fixtures](../scripts/fleet-monitor.test.mjs), [short-term growth](../web/src/operations.js). Fresh OS and runner storage feeds required. | Sequential failures use distinct native operation receipts. Paths without terminal failure events have incomplete coverage. Root growth uses consecutive increasing samples with one held out. Four-week comparisons need retained job coverage. Longer seasonal projections and external delivery are unavailable. |
| #945 · #964–967 | [Resumable selection](../web/src/repository-catalog.jsx), [assignment provenance](../web/src/broker-policy.jsx), [impact preview](../web/src/daily.jsx). The fixture checks removal and rename after reconnect. | The App lists permitted metadata. GARM registration, identity readback, workflow approval, drain and removal remain separate. The saved plan cannot transport authority between consoles. |
| #944 · #968–971 | [Host setup](../web/src/incus-host-setup.jsx), [host impact](../web/src/daily.jsx), [UTC buckets](../web/src/resource-report.js). Inspect before changing, resume at the first incomplete reported step, review connected hosts and retained slots. | Requires approved SSH targets, trusted inventory and separate placement review. Recurring windows model combined remaining slots. They lack complete arrival coverage and route-specific downtime replay. |
| #946 · #972–975 | [Overview](../web/src/main.jsx), [saved filters](../web/src/personal-view.jsx), [draft comparison](../web/src/policy-scenario.jsx). Local verification covers stale selections and uncertain write lockout. | Filters cover history within one browser origin. No cross-console session transfer. Unsaved edits remain volatile. Structural conflicts require manual review. |
| #947 · #976–979 | [Recovery reference and rollout notes](../web/src/continuity.jsx), [cost and investment model](../web/src/resource-report.js). With three ten-second jobs A/B/A on one slot, preferring A doubles B's wait from ten to twenty seconds. An ineligible host adds zero slots. | Manual site notes and unsigned recent inventory cannot certify a backup. Mixed-size replay models one source host and a compatible clone. Unserved historical demand and actual resize effects cannot be recovered from completed jobs. No purchases or billing. |

## CJ handoff

No new installed software prerequisite was identified. The optional monitor and UI can be reviewed independently. This change does not require CJ to move the current pilot. New lifecycle observation times require the corresponding writer and admin software when a site elects to upgrade. Keep the existing evidence and previous failures. The [latest #948 reconciliation](https://github.com/ShortCipher5/garm-capacity-controller/issues/948#issuecomment-7721435665) carries forward the seven installed checks. It adds no dispatch requirement for this revision. [#948](https://github.com/ShortCipher5/garm-capacity-controller/issues/948) supersedes the closed #907 for installed DIR results. The [last recorded #907 checkpoint](https://github.com/ShortCipher5/garm-capacity-controller/issues/907#issuecomment-7692820284) covers two disposable hosts, image and role materials, connectivity and TLS. It recorded no workflow execution.

| Outstanding record | Owner and next evidence, only where missing |
| --- | --- |
| #904 and #937 | Site operator links source, deployed build, site, custody, enrollment, boots, inventory and prospective startup separately. Fixed preallocation evidence cannot establish first allocation. |
| A1 → B → A2 under one shared slot | CJ links queue, original grant, registration, assignment, runner and host, completion, retirement and single release for each job. B and A2 need the predecessor's release with no manual replacement. All three remain pending in the record reviewed. |
| Retention and recovery | CJ links retained-charge blocking, interrupted operation reconciliation, drain and disabled restore results. Preserve unresolved originals. |
| #919 operator UI | Operator links installed role-specific onboarding, review, activation and readback evidence. |
| Concurrency | CJ separates mixed-size concurrency evidence from the one-slot sequence. |
| Idle and preparation | Reviewer distinguishes guarded zero idle, separately approved preparation and eligible native idle. |
| Monitoring | Reviewer links observed health, staleness and stop conditions. |
| Independent decision | Site reviewer reconciles the [remaining criteria](operator-handbook.md#cjs-remaining-installed-decisions). ZFS remains separate under #892. Production activation remains with the owner under #53. |

## Isolated visual review

The [Chromium fixture](../web/e2e/daily.spec.js) uses three fictional servers, two groups, four repositories including one onboarding, three active jobs, three waiting, a recorded CPU refusal, a pressured host and 18 completed jobs. The original capture used 332b3278. The newest [tablet review](operator-review/operations-tablet.png) includes combined refresh and decision links. All numbers are synthetic.

| View | Before | After |
| --- | --- | --- |
| Desktop | [Overview](operator-review/daily-before-1440.png) | [Overview](operator-review/daily-after-1440.png) · [Servers](operator-review/daily-servers-1440.png) |
| Mobile | [Overview](operator-review/daily-before-390.png) | [Overview](operator-review/daily-after-390.png) · [Servers](operator-review/daily-servers-390.png) |
