# Shared runner fleet strategy · 12–24 months

[Delivery](https://github.com/ShortCipher5/garm-capacity-controller/issues/938) · [Strategy](https://github.com/ShortCipher5/garm-capacity-controller/issues/983) · [Owner decisions](https://github.com/ShortCipher5/garm-capacity-controller/issues/939)

## What an operator should be able to do

Select two repositories through one GitHub App, place their eligible workflows in a shared group and see why each job ran or waited. Show how a proposed weight change affects both teams. When a host fills up, explain whether to resize a workflow, change scheduling, recover capacity or commission another server.

Keep execution self-hosted and stock GARM unchanged. Respect the [operator handbook](operator-handbook.md), [commissioning handoff](commissioning-handoff.md), [fleet evidence](fleet-operations-938.md) and [contributor rules](../AGENTS.md). Use isolated fixtures only. These plans authorize no infrastructure access, live dispatch, configuration, rollout or spending.

## Tier 1 first · Resolve the first-runner question

[PR #982](https://github.com/ShortCipher5/garm-capacity-controller/pull/982) at 400a1a4 reports targeted local regressions for explicitly commissioned empty hosts. Its description distinguishes that first allocation from idle preparation and unattended successors. [PR #981](https://github.com/ShortCipher5/garm-capacity-controller/pull/981) at f318e87 reports local console and monitoring work. Both were open at review. Refresh their status before implementation.

Use [#993](https://github.com/ShortCipher5/garm-capacity-controller/issues/993) to record the latest main revision, candidate revision, actual deployed revision if independently available and first missing transition. If existing code covers the path, link the regression and identify the remaining qualification work. If a transition is absent, record a focused engineering reproducer. Avoid another physical trial solely to fill new dashboard fields.

Keep [#948](https://github.com/ShortCipher5/garm-capacity-controller/issues/948) as the installed DIR record with all [seven prior checks](https://github.com/ShortCipher5/garm-capacity-controller/blob/f318e87b9e8cd2e22198477b12ca6b52301e4600/docs/roadmap-938.md#seven-installed-checks-from-907). Fixed preallocation, first launch, unattended turnover, concurrent mixed sizes and prepared capacity require separate results. [#904](https://github.com/ShortCipher5/garm-capacity-controller/issues/904) owns commissioning inputs, [#892](https://github.com/ShortCipher5/garm-capacity-controller/issues/892) tracks ZFS and [#53](https://github.com/ShortCipher5/garm-capacity-controller/issues/53) retains deployment authority.

## First 90 days

| Review window | Intended work | Evidence |
| --- | --- | --- |
| Weeks 1–2 | Trace the original assignment in [#993](https://github.com/ShortCipher5/garm-capacity-controller/issues/993) and interruption in [#994](https://github.com/ShortCipher5/garm-capacity-controller/issues/994). | One stable identity across queue, reservation, launch, assignment and retirement. Name the first unobserved stage. |
| Weeks 3–5 | Model A1, B, A2 under one shared slot on two hosts. Compare equal weights with a preferred repository in [#998](https://github.com/ShortCipher5/garm-capacity-controller/issues/998). | Per-job placement and wait, displaced work and unresolved charges. No manual replacement. |
| Weeks 6–9 | Tier 3 · Compare [#1002](https://github.com/ShortCipher5/garm-capacity-controller/issues/1002), [#1006](https://github.com/ShortCipher5/garm-capacity-controller/issues/1006) and [#1018](https://github.com/ShortCipher5/garm-capacity-controller/issues/1018) on the same workload. | Follow a slow job to its limiting resource, source age, workflow cohort and responsible role. |
| Weeks 10–13 | Tier 2 · Rehearse [#1009](https://github.com/ShortCipher5/garm-capacity-controller/issues/1009) and [#1013](https://github.com/ShortCipher5/garm-capacity-controller/issues/1013). Review disabled recovery in [#1021](https://github.com/ShortCipher5/garm-capacity-controller/issues/1021). | Distinguish App discovery from enrollment and raw hardware from usable slots. Reconcile the recovery copy without activating it. |

The windows are proposed review points. Preserve tier order 1 → 3 → 2. Later fixture work can proceed while external evidence is pending. A calendar date never establishes installed acceptance.

## Subsequent investments

| Window | Operator benefit | Reason to narrow scope |
| --- | --- | --- |
| 3–6 months | Reconcile prolonged turnover, diagnose slow startup, compare mixed placement and resume server preparation. | Missing timestamps, unserved arrivals or unclear ownership prevent a reliable comparison. |
| 6–12 months | Compare overlapping groups, measured profile changes, maintenance and prepared slot value. | A policy improves the average by worsening another repository’s longest waits or exhausting reserve. |
| 12–24 months | Review seasonal demand, replacements, recovery handoff and a potential additional host. | Existing profile and scheduling changes meet agreed objectives at lower cost. |

## Module reviews

| Module | Outcome | Decision in [#939](https://github.com/ShortCipher5/garm-capacity-controller/issues/939) |
| --- | --- | --- |
| [#985](https://github.com/ShortCipher5/garm-capacity-controller/issues/985) Runner lifecycle | Reconcile first launch, unattended turnover and recovery on an empty host | G12 · Which lifecycle evidence should come first? |
| [#984](https://github.com/ShortCipher5/garm-capacity-controller/issues/984) Shared scheduling | Balance repository priority, workflow size and waiting time across hosts | G13 · Which trade-off should guide priority changes? |
| [#986](https://github.com/ShortCipher5/garm-capacity-controller/issues/986) Workflow usage | Explain resource use and test runner profile recommendations | G14 · What evidence should justify resizing? |
| [#987](https://github.com/ShortCipher5/garm-capacity-controller/issues/987) Fleet health | Keep hosts usable through disk growth, stale readings and incidents | G15 · How should operators receive warnings? |
| [#989](https://github.com/ShortCipher5/garm-capacity-controller/issues/989) Repository groups | Manage GitHub App repositories and shared runner policies throughout their lifetime | G16 · How much onboarding should be reusable? |
| [#988](https://github.com/ShortCipher5/garm-capacity-controller/issues/988) Servers | Take an additional server from inspection through maintenance and replacement | G17 · What may guided onboarding prepare? |
| [#991](https://github.com/ShortCipher5/garm-capacity-controller/issues/991) Operator console | Resolve a delayed build from Overview without losing unfinished work | G18 · Which console journey comes first? |
| [#990](https://github.com/ShortCipher5/garm-capacity-controller/issues/990) Continuity | Maintain a reliable fleet through recovery, version changes and site loss | G19 · Which recovery objective should be funded? |
| [#992](https://github.com/ShortCipher5/garm-capacity-controller/issues/992) Capacity planning | Choose between more servers, smaller profiles and better scheduling | G20 · When should capacity investment be recommended? |

## Review scorecard

- Reconcile arrivals, starts, cancellations, unresolved jobs and missing observation periods. Show median, 95th percentile and longest wait by repository with sample counts and oldest still waiting.
- Separate measured CPU, memory, storage and inode consumption from reserved budgets. Keep unknown resources charged until authoritative reconciliation. A disabled admission path alone cannot establish that a host is drained.
- Report workflow revision, matrix leg and historical group coverage. Leave ambiguous samples unassigned. Attribute elapsed intervals only where both observations exist.
- Compare successful runner minutes, retries, failed work, preparation, reserve and unattributed cost. Keep registered stock idle separate from guarded preparation, which defaults to zero with at most one per eligible lane under [#924](https://github.com/ShortCipher5/garm-capacity-controller/issues/924).
- Review G01, G02 and G04 first. At each monthly review record the strongest counterexample, evidence class and a continue, narrow or defer recommendation. Store only redacted results in GitHub.

## Implementation checkpoint · isolated candidate

Starting main `6b55b452` includes #981. See the [issue evidence and screenshots](strategy-review/README.md), [original runner regression](turnover-983.md), [automatic producer limits](producers-983.md) and [administration guide](management-983.md).

The initial #982 prospective scope changes the first reservation boundary. Two successful first epochs on different hosts cannot establish a third allocation on a previously used host. The [local evidence table](turnover-983.md#first-runner-and-successor--993) distinguishes that refusal from full admission, where A1/B/A2 reached verified original releases. Eight refused attempts in the fixture reached a durable hold. The diagnostic preserves the last classified failure across restart. Owner decisions remain in #939. In particular no proposed timing, price, sizing rule or placement strategy changes the installed defaults.

Combined checks use a disposable copy of the implementation with #982 `09fd555b`, which includes #1029 `d1fec642`. The earlier rendering conflicts were reconciled on CJ's branch. Neither branch is included as a parent of this candidate. The read-only dashboard tests and asset build exercise source compatibility. They establish no hosted packaging, live pilot or production result.
