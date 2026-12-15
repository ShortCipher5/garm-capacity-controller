# Fleet strategy exercise · #983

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
