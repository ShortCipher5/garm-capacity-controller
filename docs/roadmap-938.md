# Fleet operations review

**Integration choice.** The [pilot patch inventory](pilot-integration-948.md) separates the runtime fixes from optional management work. #993–995 now cover a controller and writer restart after planning with three competing jobs. #997–1000 add a broker comparison for overlapping host groups after the winning job is matched. #1001–1004 add ranked history with per-column coverage. #1005–1008 keep unresolved incidents open on partial lifecycle pages. #1013–1020 add a third-server rehearsal and per-host operator guidance.

**#948 / #950 / #993 update.** See [post-#982 turnover](turnover-983.md) for the prospective wait, separate authorization, fresh stock and physical inventory and competing demands. The installed checkpoint stays open.

## Shared server implementation · #919 and #983

| Area | Implementation and local evidence | Boundary |
| --- | --- | --- |
| #984, #997–1000 | Saved placement strategy in `6e2611f0`, `27effb12`, `ee9b282b` and `40ca85f5`. [Three-size fixture](../internal/brokerinput/placement_linux_test.go) in `0f93e416` checks five repositories across two servers and plan parity. | Optional. Eligible equivalent routes only. No migration or throughput guarantee. |
| #987, #1005–1008, #1031 | Signed cumulative counters, host-specific [rolling admission](../internal/pressurepolicy/cpu.go), SQLite replay, broker and writer gates, pressure incidents in `76c62f56`. [Browser review](strategy-review/README.md#reviewing-a-shared-server--1031) in `4ac7607e`. | Admission only. Existing capsule partitions use fixed limits. Dynamic aggregate throttling, live inheritance and an independent host-wide heavy-profile count remain open. |
| #986, #1001–1004 | `a6f804bf` and `3e684bce` connect [comparable archive jobs](../internal/adminview/anomalies.go) to the existing incident journal and local history. | Writer opt-in. No classification when identity or sampling is insufficient. No automatic resizing. |
| #988, #1013–1016 | `85b63099` adds setup receipt history, expired approval handling and separate connector and enrollment progress. Nine disposable browser cases. | Existing privileged preparation and physical acceptance are separate. |
| #985, #993–996 | [Existing narrow runtime fixes](pilot-integration-948.md) retained without changing the pilot. | Scenarios are connected within their respective tests. No single 20-step installation, turnover, monitoring and replacement run was completed. #948 stays open. |

## Follow-up implementation · #983

The [per-module evidence](strategy-review/README.md#evidence-by-issue) supplements this earlier register. #953 and #955 now have comparative physical placement, shared limits, timed reserve and explicit displacement. #956–959 have opt-in leased workflow and verified original capture, measured phase review, cohort exclusions and a paired resizing experiment. #963 compares weekly errors using separate held-out intervals. #967 and #972 now have transfer and recovery reviews. #979 now partitions closed charges across measured execution, explicit residency and other reserved time. Bounds and missing observations remain visible.

For #948, read the [successor result](turnover-983.md) before drawing conclusions from first birth. No new physical run is required to populate these views. #904, #892 and #53 keep their separate authority.

The installed baseline belongs to CJ. No management change or local check requires a new pilot revision. Keep [#948](https://github.com/ShortCipher5/garm-capacity-controller/issues/948) for installed evidence and [#939](https://github.com/ShortCipher5/garm-capacity-controller/issues/939) for decisions. See the [operator handbook](operator-handbook.md), [earlier console review](fleet-operations-938.md) and [commissioning handoff](commissioning-handoff.md).

Integration commit `c810b8ec` joins main `9183b86a` and the four unique commits through #981 `f318e87b`. It retains the original-request intervals and verified release evidence, queue replay, writer journal and private setup plans. The writer advertises its evaluator so the standalone collector can decline duplicate work. See [archive operation](fleet-observations.md), [monitor deployment](../deploy/fleet-monitor/README.md) and [integrated browser evidence](daily-review/README.md#integrated-review). “Local” means an engineering path exists for the stated case. It does not assert installed acceptance. “Partial” identifies a narrower implementation or missing evidence producer. “Site” requires independent installed work. Existing repository tests cited here are evidence locations, not a claim that every suite was rerun.

## Per-issue checklist

| Issue | Status | Connected behavior and boundary |
| --- | --- | --- |
| #948 | Site | The seven rows below carry #907 forward. No new authenticated A/B/A evidence. |
| #949 | Local | Continuity compares independent setup failures, distinguishes first use and retains missing rows against a captured baseline. Release, workflow authority and custody require independent checks. |
| #950 | Local + site | Recent original requests, held siblings, wait decisions and release receipts remain visible. Lost-reply and turnover fixtures in internal/tier1writer cover replay. A bounded feed cannot prove every successor or physical absence. |
| #951 | Local + site | Original-level preparation, hit, miss, idle and held intervals in web/src/occupancy.jsx. Verify actual contention, continued charging and cold versus prepared behavior independently. |
| #952 | Local | Freeze policy-matched capacity, queue and charges. Compare ranked starts, shares, holds and caps. One latest recorded route per unambiguous waiting job. No all-route allocator prediction. |
| #953 | Partial | internal/brokerinput/lane_review_linux.go records planner candidates, first-round ranks, constraints, competing proposals and original policy. Review from Queue and Job archive. Pre-planner errors and every later ranking round are outside capture. |
| #954 | Local | Broker regression around 1,799 / 1,800 / 1,801 seconds under small-job arrivals and an oversized request. Existing sibling and restart checks remain separate. |
| #955 | Local + site | Compare explicit preparation outcomes, cold starts, waits, resource hours and displacement in occupancy.jsx and recorded-replay.jsx. Prepared capacity never implies registered idle eligibility. Actual hits and residency require original receipts. |
| #956 | Local + producer | internal/observations/event.go accepts run, attempt, revision, logical job, matrix and requested labels. The original stock assignment alone lacks these fields. A trusted exporter must supply them through capacity-observations. |
| #957 | Local + producer | internal/adminview/observations.go and web/src/observation-review.jsx expose ordered original events including boot, guest readiness, registration, termination and release. Authorization intervals stay separate. No backfill from unrelated clocks. |
| #958 | Local | fitReview in observation-review.js gates on six independent successful first attempts, a stable revision and allocation, adequate samples, all peaks with 20% headroom and a later holdout. A jump above 1.5 times the training median stops review. No runtime forecast. |
| #959 | Local + producer | internal/observations/query.go counts distinct observed repository and job pairs across pages. Compare measured gauges, counter deltas, outcomes, recorded group and profile revisions. Unseen jobs and unsampled peaks remain unknown. |
| #960 | Local | Runner bytes and inodes are distinct from Linux root storage. A short projection needs current, decreasing samples without a large gap. No cleanup action. |
| #961 | Local | Optional writer journal, 15–300 second interval, restart recovery, gaps and persisted sequential failures. scripts/fleet-monitor.mjs defers to the advertised evaluator. No external delivery. |
| #962 | Local | internal/adminview/incident_signals.go adds scope, maintenance suppression, severity, advice and stage evidence. Acknowledge, mute temporarily, record handover and verify recovery or recurrence. No automated repair. |
| #963 | Local + producer | Compare four UTC weeks, overlap, coverage and holdout error in occupancy.jsx. Use reported outage intervals and separately selected synthetic history. Missing reports cannot certify uninterrupted observation. |
| #964 | Local | Save a seven-day private-browser checklist, resume against current catalog and recheck before linking. This assumes an operator-private browser profile. No account roaming. |
| #965 | Local | Selection provenance, retained assignment disposition and current membership review before saving. A selection never constitutes registration. |
| #966 | Local + site | App selection, stock handoff, identity readback, group, route and workflow checks. Actual eligibility and first assignment need writer observations. |
| #967 | Local + site | web/src/withdrawal.js retains original IDs across re-save, checks identity, policy, blockers and matched releases. Native verification and provider cleanup are separate observations. Missing originals stay unresolved. |
| #968 | Local + site | Encrypted target and journey resume after reading current profiles. Discard reviews and repeat inspection before any change. Exact installed preflight, setup and monitoring remain separately authorized. |
| #969 | Local | Detected totals, reserve and mixed size previews, independent host and group ceilings. Missing inventory cannot qualify a host. |
| #970 | Local | Withdraw multiple hosts in the impact view. Compare linked demand, other budget fits, idle registrations and retained originals. Verify alternatives with the writer. |
| #971 | Local | Compare three UTC starts and local offsets. Model a second overlapping withdrawal and export with stop conditions. Slots after exclusion are a reviewed input. |
| #972 | Local | web/src/handoff.js and handoff.jsx recheck site-scoped references against a fresh independently authorized summary. Return deliberately to the matched mapping. No credentials transfer or implicit site trust. |
| #973 | Local | Daily overview shows queue, active jobs, longest wait, server measurements, repository fits, holds, incidents and recorded decisions. Explicit independent reads and expiry apply. |
| #974 | Local | Named route views and saved history filters include recorded group IDs in ci-health-filters.js. Rows lacking historical membership cannot match by current policy. |
| #975 | Local | Compare current, original and draft fields. Selectively reapply supported edits after validation. Membership changes need separate review. No automatic mutation retry. |
| #976 | Local + site | Keep backend, site, topology, release and reviewer history in an opt-in encrypted board. No candidate inherits approval. |
| #977 | Local + site | Compare disabled inventory fingerprints and charges. Missing writer or recent operation remains unresolved. Independent custody, consistency and fencing are separate. |
| #978 | Local | recorded-replay.jsx compares known eligible routes, host withdrawal or copy, group and repository caps, weights, priority, profile size and a spare. Fixed durations, no prediction for an unobserved route or unsupported idle mode. |
| #979 | Local + producer | residency in observation-review.js reconciles supplied period cost to cents using observed execution and explicit closed intervals. Inspect held, preparation, failed and unknown shares. No extrapolation from an open charge. |

## Evidence boundaries

“Producer” means the repository supplies ingestion, storage and presentation. Continuous export of every provider, guest and GitHub observation is still missing. Planner capture is optional and best effort. It cannot recover decisions made outside the recorded selector. Historical replay only uses observed routes with comparable budgets and completed runtimes. It does not model arbitrary new pool eligibility or the entire stock idle lifecycle.

For a synthetic #979 reconciliation over 30 days, assume one continuous slot costing 720 and two continuous slots costing 1,440 on a second host. Each slot-hour costs one unit. On the first host, X runs two hours, Y three and one hour is held. On the second, Y runs four hours, Z six and preparation occupies two. The two reports reconcile to 2,160 with 15 execution units, three held or prepared and 2,142 unattributed. Missing occupancy cannot establish idle waste.

## Seven installed checks from #907

Keep the earlier [failed checkpoint](https://github.com/ShortCipher5/garm-capacity-controller/issues/907#issuecomment-7692820284) and [runtime evidence](https://github.com/ShortCipher5/garm-capacity-controller/issues/907#issuecomment-7691361702) attached to the record. Check for newer evidence before repeating any case. Each entry needs the actual candidate, site, evidence time and independent reviewer.

| Owner and evidence | What still needs confirmation |
| --- | --- |
| CJ and host custodian · #904 | Clean install and upgrade, separate roles, credentials, challenge freshness, observers, baseline stock CI, checkpoints and mismatched readiness rejection. |
| CJ and UI reviewer · #919 | Two hosts, two authorized repositories, active writer limits, group, sizes, priorities, revocation, stale reviews, lost replies and restart readback. |
| CJ and workflow owners · #948 | Under an approved cap of one, link A1, B and A2 to queue, original runner, host, retirement proof and successor. No manual replacements. Keep the separate fixed trial and first birth evidence distinct. |
| Host and writer operators · #951 | Concurrent different sizes, independent slots, blocked third demand, held sibling after restart and physical CPU, memory and storage floors. |
| Capacity operator · #951 and #955 | Compare cold and prepared zero/one with separately eligible stock idle. Verify no early registration, continuous charging and withdrawal. |
| UI and observer reviewers · #268 | Correlate admission, pressure and runner usage with original job identity. Exercise expiry, rotation, unsupported measurements, retention and sizing. |
| Independent recovery reviewer · #53 | Pause and completely drain, detach, verify native cleanup, back up consistently, assess the disabled restore and rehearse rollback. No production activation by implication. |

Follow the [guarded DIR runbook](../deploy/guarded-dir/OPERATOR_RUNBOOK.md). ZFS remains separate under #892. No incident, cost estimate or site record authorizes an installed operation.

## Runtime follow-up · #1031

* The [local governor](../internal/runnercpu/control_linux.go) computes a bounded runner allowance from measured host and subtree counters. The [kernel adapter](../internal/runnercpu/boundary_linux.go) writes only the separately commissioned parent quota. The host inventory helper performs a second read. The [deployment contract](../deploy/runner-cpu/README.md) defines supported ownership, recovery and evidence requirements. No active kernel qualification has been performed.
* #984 and #997–1000 have [server-wide heavy accounting](../internal/admission/heavy_linux_test.go) across retained originals, grants and overlapping groups. #989 and #1011 support [explicit policy links and overrides](../internal/admission/templates_linux.go). No automatic opt-in or scope expansion.
* #988 and #1013–1016 link [server preparation and enrollment](../web/src/server-progress.jsx) to policy and maintenance controls. Existing authorization and separately managed dependencies remain required.
* #986–987 and #1001–1008 correlate the [historical throttle counters](../internal/adminview/anomalies.go) with anomalous runs. These are sampled co-occurrences within a shared boundary.
* [Three-server exercise](../internal/runnercpu/fleet_linux_test.go) uses synthetic CPU and service inputs. It verifies a three-size workload across two overlapping groups and five repositories with an overflow route. At exhaustion two jobs fit, one fits during dedicated-host drain, and four including two heavy jobs fit after restoration and credit expiry. [Restart and response loss](../internal/runnercpu/control_linux_test.go), browser onboarding, SQLite grants, anomaly history and turnover are separate fixtures. No single installed or end-to-end 22-step run is claimed.

### Guarded DIR guest enforcement and placement · #983 / #1031

The host service can split a reviewed CPU ceiling across dedicated capsule slices. The native owner can require pool-specific readback and compile an individual guest bandwidth ceiling. See [installation and recovery](../deploy/runner-cpu/README.md#alternative-for-guarded-dir-capsules). The broker hashes the snapshot after pressure exclusions and shared-host preferences. Existing reservations retain their charges. No new database schema or automatic activation. Preserve consistent SQLite snapshots, owner journals and CPU history. Upgrade inventory readers, writer, owner, host service and console together before opting in. Drain and remove new policy fields and evidence before rolling back strict readers.

Reproduce the separate local exercises on Linux with CGO and the repository Go toolchain.

```sh
go test -count=1 ./internal/runnercpu ./internal/nativecapsule ./internal/brokerinput ./internal/tier1writer -run '^(TestDIRBudgetRestart|TestDIRScopeAndLayout|TestDIRNewBootRequiresNewWindow|TestGuestQuotaReadback|TestRunnerFleetRecovery|TestLedgerBindsHostPolicyToPlacement|TestThreeWaitingJobsRestartBeforeGrantDispatch|TestCapsuleStandingTurnover|TestUnattendedMixedSizeSlotsTransferExactCharges|TestPreparedOriginalRequiresPositiveProofAndExactDemand|TestPreparationCompetingDemandRequestsPositiveWithdrawal)$'
```

The cap-one writer fixture exercises A1 → B → A2 with standing authority. Separate tests cover concurrent reservations and positive withdrawal of unregistered preparation. Guarded registered idle remains disabled. The five-repository scheduler exercise uses synthetic counters, two shared slice adapters and a serialized journal restart at minute 179. At 90 full-host CPU minutes in three hours it placed two jobs, falling to one with the dedicated host draining. At minute 181 it placed four including two heavy jobs. These are placement counts. No guest throughput was measured. [Desktop](strategy-review/runtime-desktop.png) and [tablet](strategy-review/runtime-tablet.png) show disposable evidence.

Keep installed turnover under #948, commissioning inputs under #904, owner decisions under #939, ZFS under #892 and production approval under #53. The separate #1032 workflow covers A → B only. It cannot establish repeated turnover, reboot recovery or effective guest CPU isolation.

### Commissioning continuity and weighted DIR bandwidth · #988 / #991 / #1031

- **#1013–1016.** The lifecycle read now checks enabled hosts for stale inventory, policy-matched CPU evidence and uncovered DIR pools alongside enrollment and outstanding obligations. Setup receipt follow is bounded and read-only. Browser tests cover lost responses, changed recipe identity, continuation and scoped policy navigation. The application cannot issue its own host trust or standing operating approval.
- **#984 / #1031.** Optional per-slice weights, measured demand, protected floors and two-phase readback extend the existing host actuator. Individual ceilings still apply. In the controlled five-repository run, two overlapping groups and three hosts retained the 180-minute boundary behavior above. After recovery, one background core and shifting demand moved the shares from 3050/50 at minute 186 to 1550/4550 mCPU at minute 192. The weighted allocator also exercises a lending lane in each position of a three-lane host. See [disposable verification and rollback](../deploy/runner-cpu/QUALIFY.md).
- **#985 / #948.** The standing-authority fixture now restarts the writer and reopens both provisioning adapters at zero between B and A2. It checks consumed stock grants against stock releases and both original DIR allocation IDs against released lane records. Jobs 91, 92 and 93 completed on A epoch 1, B epoch 1 and A epoch 2. There was no new approval. This is a separate SQLite and local adapter exercise from the weighted fleet test.
- **#986.** The [console](strategy-review/runtime-tablet.png) distinguishes sampled quota, measured consumption and unknown history. Multi-pool shares do not prove per-repository attribution. Real busy guest throughput, physical separation, fault recovery and installed turnover remain unverified here.

Integration review against main `5fa50997` found the main history already present. The narrow pilot changes through `5d4f025c` have equivalents in the fleet branch. No pilot cherry-pick is needed. If the pilot lands first, retain both `dirQuotaReady` and `!route.SuccessorHeld` in the overlapping lane selection condition. Resolve the add/add overlap in `internal/tier1writer/grant_restart_linux_test.go` with the fleet version, which extends the same pilot tests with the idle restart. If #1032 at `532f88ca` lands first, keep both the successor handoff and installed pair links in the guarded DIR operator runbook. Review the actual resulting heads again before integration. No deployment or installed acceptance follows from this reconciliation.

### Product integration following bd486983

| Scope | Implementation and local evidence | Qualification boundary |
| --- | --- | --- |
| #988, #1013–1016 | `a72c95b9` links a uniquely pinned inventory observation to the setup target, checks the reviewed target revision before effects, reports live phases and preserves receipt recovery. Browser checks cover configuration drift, lost installation replies, connector discovery and paused enrollment. | The infrastructure owner controls pins, separate credentials, trusted connector, storage, network, native custody, CPU enrollment and activation. Automated package setup covers the supported Debian 13 recipe. |
| #986, #1001–1004 | `78f9db17` archives job disk I/O alongside original guest counters. The bounded archive projection compares signed physical intervals with completely contained job spans. The replay reopens SQLite after duplicate delivery and measures 7,200 estimated host CPU seconds, 10 matched job CPU seconds and 1,800 seconds of separate managed coverage. | No attribution from aggregate quota counters. The remainder includes unmeasured work and system activity. Exact logical job, revision, matrix, network and cache details require source evidence. |
| #987, #991 | `c4af397e` records anomaly job references, checks ownership overlaps, separates preparation standby and uses job-only monitor pagination. The background comparison limit remains 8,192 job events. Larger workloads show a coverage gap. | Enable the configured capture, reader and incident monitor separately. Comparisons need comparable authoritative prior runs. |
| #984, #1031 | `96f418d2` adds a sustained-load scenario to policy review. The existing scheduler and runtime service retain authority. The local quota recovery fixture moves two shares from 3,050/50 to 1,550/4,550 mCPU as demand shifts. | Verify real guest load, unrelated workloads, restart and quota readback on disposable DIR hardware. |
| #985, #948 | The original writer test completes jobs 91, 92 and 93 on A1, B1 and A2 with a restart and standing authority. The broker idle match is single-use. | These are local adapters. Keep guarded idle disabled and preserve all seven installed checks above. |
| #989–992 | [Browser walkthrough](strategy-review/README.md#commissioning-and-resource-walkthrough) links Overview, incident references, retained group history and individual jobs. Replacement tests keep existing charges. | Browser, commissioning, quota and writer tests use separate disposable boundaries. They do not establish one installed fleet workflow. |

**Integration.** Main `5fa50997` is already an ancestor. Keep the independent pilot pinned. Use the conflict guidance immediately above if either pilot history lands first. Upgrade archive readers, incident readers, writer and bundled console together before enabling new capture fields. This pass adds optional payload fields without a new SQL schema. Older strict readers may refuse newer rows. Preserve consistent SQLite snapshots and matching journals, verify a disabled restore before rollout and reconcile newer outstanding obligations before rollback. Do not replace a live ledger with an earlier snapshot. No new approval or host policy is enabled by the upgrade.
