# Fleet strategy exercise · #983

**Host readiness walkthrough.** Compare the [desktop](continuity/readiness-daily-servers-1440.png), [laptop](continuity/readiness-daily-servers-1280.png) and [tablet](continuity/readiness-daily-servers-820.png) views. Review the observed server condition, pause, storage check and retained runners separately. Use [the successor procedure](../successor-handoff.md) for full rollout approval.

All examples here are isolated. They grant no permission, spend, placement or release. [Tier 1 observations](../turnover-983.md) distinguish the SQLite writer exercise, the longer planner and journal simulation, and the installed trial. [Observation producers](../producers-983.md) and [management workflow](../management-983.md) cover the two optional integrations.

## Operator walkthrough

1. Connect with the disposable read role. On [Overview](overview-1440.png) inspect three waiting jobs, three running jobs, four charged slots and the host with inode pressure. **Investigate oldest** selects the original workflow and attempt. Check the recorded refusal and current route constraints. Follow the policy link, then return to the same review. The [tablet view](overview-820.png) retains the queue.
2. With two disposable server enrollments, create small, medium and heavy profiles. Review different caps, priority and weight before saving the group. [Fleet management](../../web/e2e/fleet-management.spec.js) verifies the persisted readback. [Policy recovery](../../web/e2e/policy-recovery.spec.js) uses intercepted responses to exercise template exceptions, local encrypted drafts and a lost write reply. Native credentials never enter these plans.
3. For historical analysis open **Job archive**, choose **Synthetic fixture**, read both pages and compare [observed demand](demand-820.png) with the [sampled subset](archive-1440.png). The fixture uses a 4 CPU, 8 GiB host and a 12 CPU, 24 GiB host with Koryun, KorFlow, Parrotific, DocAIO, RobotechBridge and Examples. The names are test labels. The [fixture server](../../web/e2e/server/observations.go) runs the broker and reopens the database before serving the archive over TLS.
4. Inspect [candidate routes and competitors](ranking-820.png). Select Koryun build 101 and inspect the [measured sample and holdout](sizing-390.png). Compare only the same revision and matrix leg. Inspect failed alternatives under **Matched profile experiment**. The paired fixture covers a faster retry, a failure and an incomplete sample.
5. In [Replay recorded routes](planning-1440.png) exclude a host, change strategy, enter the proposed capacity after reserves and compare wait per repository. The hypothetical machine inherits the first host’s compatible routes only in the model. Enter a commissioning delay and cost using the same billing currency. Inspect the changed jobs. Preserve zero preparation unless independently approved.
6. Inspect the scoped storage gauge, then the incident digest. Use **Continuity → Shift handoff and recovery changes** with a private alias. Export a redacted report, obtain independent authorization on the reviewing console and compare the earlier file against fresh reads. This file cannot restore a database or authorize a takeover. Keep the copy disabled. Identify any retained original missing from either window.
7. Verify server replacement and repository withdrawal separately. Retain custody and charge for every unresolved original. Reconcile the owner ID and App listing after a transfer. No eligibility moves with a display name.

The daily screens use intercepted reads. The archive, administration, hosted-provider substitutes and incident restart checks have separate lifetimes. The exercises have separate data and do not establish installed turnover. The second operator must check site identity and actual receipts independently.

## Reproduce locally

Use Linux with the pinned Go toolchain, CGO, SQLite build dependencies, web dependencies and Playwright Chromium. In a disposable checkout with no services running, select the fixtures explicitly. Build with the compatible dashboard correction when exercising incomplete reads.

```sh
go test ./internal/tier1writer -run '^TestTurnover' -count=1
go test ./internal/adminview -run '^TestIncident(AcceptedAndMissingTerminalAcrossRestart|JournalWithoutBrowser)$'
cd web
node --test src/history-replay.test.js src/workload-study.test.js src/observation-review.test.js src/broker-policy-assistance.test.js
GARM_E2E_OBSERVATIONS=synthetic DAILY_CAPTURE="$(mktemp -d)/strategy" npx playwright test daily.spec.js observation-review.spec.js policy-recovery.spec.js fleet-management.spec.js --workers=1
```

## Evidence by issue

| Module | Source and observed scope | Remaining limit |
| --- | --- | --- |
| #985 · #993–996 | [Turnover results and per-stage holds](../turnover-983.md). The prospectively admitted first epoch differs from every later epoch. | Full admission remains separate. Real guest and workflow execution, restart and terminal custody remain under #948. Cancellation before and after assignment is not exhaustively injected into every process. |
| #984 · #997–1000 | [Replay](../../web/src/history-replay.js) compares first compatible, tightest fit and preserving scarce hosts. Shared physical budgets, multi-group ceilings, weights, waits, aging, timed reserve and displaced arrivals use one deterministic event loop. | Eligible historical routes only. No unobserved active charge reconstruction, arbitrary topology creation or live scheduler change. The model uses occupied slots for weight and cannot reproduce every dominant-resource choice. |
| #986 · #1001–1004 | [Producers](../producers-983.md), [phase and period analysis](../../web/src/workload-study.js) and [paired examples](../../web/src/workload-study.test.js). Partial and failed runs stay visible. | Original revision and matrix need an explicit source. Matched later attempts are subject to retry bias. The 30-day review expiry is an advisory UI setting. |
| #987 · #1005–1008 | [Durable incident tests](../../internal/adminview/incident_continuity_linux_test.go), scoped storage observations, weekly held-out forecast errors and [digest](../../web/src/shift.jsx). | Signed OS evidence lacks swap and root inode fields. Cache, image and scratch ownership cannot be recovered from aggregate filesystem changes. Quiet hours are a preview. |
| #989 · #1009–1012 | [App identity review and group defaults](../management-983.md). Repository overrides, overlap, retained assignments and unresolved mappings remain visible. | No inferred owner transfer, auto-registration, automatic stale workflow deletion or assignment of unseen membership. |
| #988 · #1013–1016 | [Server capacity and replacement](../../web/src/server-rehearsal.js) compares actual routes with candidate budgets and independent prerequisite checks. | Installation, commissioning, withdrawal and adoption require separate authority. No transfer of DIR evidence to ZFS. |
| #991 · #1017–1020 | [Draft recovery](../management-983.md#recover-work--1017), original-job navigation, keyboard and responsive review, private handoff. | Local plans require explicit saving. No account roaming or blanket accessibility certification. |
| #990 · #1021–1024 | [Fingerprints and upgrade impact](../../web/src/shift.js) compare recent assignments, releases, inventory, groups, policies and incidents. Site loss is modeled by excluding all selected servers together. | Reports are bounded and unsigned. Missing rows stay unresolved. A multi-host site with unobserved obligations requires independent inventory. |
| #992 · #1025–1028 | [Investment comparison](../../web/src/recorded-replay.jsx), distinct demand categories, [closed occupancy](../../web/src/observation-review.js), failed attempts and unassigned residual. | Unknown demand has no invented duration or price. Costs use one local currency and supplied period. Missing sources preclude a reliable purchase recommendation. |

The all-jobs denominator covers distinct observed repository and job IDs. Filters can remove evidence. Unknown attempts, missing arrival, dropped samples, ambiguous routes, changed limits, missing terminal observations and clipped pages all reduce confidence. A model starts with empty budgets and never proves current headroom. Compare estimates with original charges before proposing changes.

## Successor integration on main 5fa50997

* **#985, #993–996.** The [connected writer trace](../turnover-983.md) now uses the writer's stock and host reconciliation path. The test exercises the same journal before and after an independently supplied host decision. The earlier 100-arrival test models allocation and host effects. It never established 100 writer-backed executions.
* **#984, #997–1000.** In Repository capacity policy, select **Queued job placement → Preserve sole fits** (`placement` set to `preserve_sole_fits`). Select **Default** (`default`) to revert. Older editors that omit the field retain the saved strategy. The grant planner, guarded stock lanes and allocation preview use the saved revision. The [allocator](../../internal/capacitybroker/mixed_placement_test.go) prefers destinations that leave fewer queued pools without a fitting host. For single-host templates it compares direct matches for the same job with equal rank, repository, size and profile. It keeps existing charges and commissioned routes. Pools may represent overlapping demand, so this heuristic cannot guarantee maximum throughput.
  * The [five-repository comparison](../../internal/brokerinput/placement_linux_test.go) gives two 500 mCPU jobs, two 1,500 mCPU jobs and one 12,000 mCPU job to a 4 CPU / 8 GiB server and a 12 CPU / 24 GiB server. The first small job can use either server. The default choice leaves the heavy job waiting and places four jobs. Preserving the large server places all five. With a simulated exhausted CPU window on the small server, the first job takes the large server and four jobs wait. With a 180-minute allowance at 50%, the fixture records 90 full-load minutes followed by 90 idle minutes. One more idle minute restores 60 full-host seconds and all five placements. This checks local lane plans, grant batches and scaling previews. No runners start.
* **#986–987, #1001–1008.** [Bounded signed history replay](../producers-983.md) isolates rejected sources and recovers delayed reports within the configured window. An unobserved guest boot, unreported matrix metadata or unmeasured storage category remains unavailable.
* **#988, #1013–1016.** [Completing setup](../successor-handoff.md) checks the original boot, setup digest, preserved mounts and all host preflights. An unresolved preflight retains the existing record. The [third-host exercise](../../internal/tier1writer/active_scope_expansion_linux_test.go) stages an additional authorized scope, observes the expanded inventory, checks the new and existing routes, and retains history after drain. This is a local host adapter.
* **#990–991, #1017–1024.** The server rows display the current writer's scoped policy when available. Mixed pools require separate inspection. Keep the disabled snapshot and retained originals separate from the current writer. The WAL and unknown-charge restore tests exercise the backup boundary. No container image or site deployment is certified.

The active writer, lane provisioner, gateway and onboarding tool can be built together in a disposable Linux checkout with the pinned Go compiler and CGO. The following commands do not invoke a service.

```sh
out=$(mktemp -d)
go build -o "$out/" ./cmd/capacity-tier1-writer ./cmd/capacity-dir-lane-provisioner ./cmd/capacity-gateway ./cmd/capacity-dir-onboard
(cd "$out" && sha256sum capacity-* > SHA256SUMS && sha256sum -c SHA256SUMS)
go test ./internal/tier1writer -run '^TestTurnover(AfterSeparateApproval|WithoutChangingAdmission)$' -v
go test ./internal/dircustody ./cmd/capacity-tier1-writer -run '^Test(CompleteBirthSetupRequiresIndependentLiveChecks|ReviewSuccessorOffline)$'
```

### Daily handoff walkthrough

Open Overview and inspect server utilization. Compare the writer rollout, observation age and responsible role. Follow the commissioning action for a prospective host. On a missing or unfamiliar policy, check the writer observation before deciding whether the host is eligible. In the job archive open **Where time and memory go**, choose a ranking, check coverage and follow the job number to the timeline. For expansion, compare a third server and then withdraw the old one in rehearsal. Check retained charges before considering a maintenance decision.

[Desktop](continuity/readiness-daily-servers-1440.png) · [Laptop](continuity/readiness-daily-servers-1280.png) · [Tablet](continuity/readiness-daily-servers-820.png) · [Phone](continuity/readiness-daily-servers-390.png). Synthetic Overview captures only.


## Reviewing a shared server · #1031

From the disposable TLS browser fixture run `node e2e/daily-walkthrough.mjs --shared` in web. Use the fixture's default URL and SPKI file, or supply its loopback URL in `GCC_LOCAL_URL` and its pin file in `GARM_E2E_SPKI_FILE`. This path intercepts synthetic reads. It stops at review and sends no policy mutation.

1. On [desktop](shared-desktop.png) load job timing, host readings and repository limits. Compare the latest CPU sample with the longer average. Check the delayed job and the separate inode warning.
2. On [tablet](shared-tablet.png) open the shared server policy. Edit the short and long ceilings. Review the 90-minute allowance before any authorized save. See [policy interpretation](../operator-handbook.md#shared-servers-and-cpu-allowances--1031).
3. For actual mutation, retention, replay and alternate-host checks see [the SQLite fixture](../../internal/admission/fair_use_linux_test.go). Its counter inputs are simulated. [Signature tests](../../internal/hostinventory/signed_metrics_linux_test.go) independently reject altered ticks.

## Runtime policy walkthrough · #1031

The same disposable `--shared` run now captures [the runner quota on Overview](runtime-desktop.png) and [the enforcement policy review](runtime-tablet.png). These are synthetic browser observations. Compare managed load with other accounted activity, inspect the three-hour budget and set a heavy threshold and ceiling together. Review the full policy before applying. The application cannot enable the separate [host service](../../deploy/runner-cpu/README.md). Its first verified observation and ongoing policy match are separate requirements.

Use **Servers** to check each enrollment and review a policy source. Link servers deliberately to a fleet or class policy. Test maintenance against fresh lifecycle evidence and keep retained responsibilities visible. For a slow run, inspect the incident's overlapping quota and throttle readings. A reduction is a configured restriction. A throttle counter increase records contention somewhere in the approved subtree. Neither establishes that a particular job slowed because of the restriction.

### Commissioning and resource walkthrough

With the existing disposable TLS browser harness, run the SSH inventory, Incus setup and server profile specs. Use the synthetic observation setting below for the archive exercise. Use an absolute temporary capture prefix for screenshots.

```sh
cd web
GARM_E2E_OBSERVATIONS=synthetic DAILY_CAPTURE="$PWD/test-results/connected" \
  node_modules/.bin/playwright test e2e/observation-review.spec.js
```

The [accounting view](connected-accounting-1440.png) and [tablet view](connected-accounting-820.png) use a reopened SQLite archive with synthetic observations and production broker rankings across three hosts, six repositories and two overlapping groups. Ten of thirteen job identities have usable CPU deltas. [Job 107](connected-slow-job-1440.png) took 300 seconds against a 120 second median over six earlier executions. Inspect the measured profile review, compare routes with a host excluded, group usage by historical membership and reconnect.

The separate [CPU review](sustained-tablet.png) uses the shared walkthrough. With 12,000 mCPU, a 50% three-hour allowance, a 5% margin and 1,000 mCPU background use, 4,699 additional whole mCPU stay below the threshold. The [overview](runtime-desktop.png) and [quota readback](runtime-tablet.png) use disposable responses. No physical measurements or installation are implied.
