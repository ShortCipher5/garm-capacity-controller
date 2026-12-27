# Shared runner fleet strategy · 12–24 months

[Delivery #938](https://github.com/ShortCipher5/garm-capacity-controller/issues/938) · [Strategy #983](https://github.com/ShortCipher5/garm-capacity-controller/issues/983) · [Owner decisions #939](https://github.com/ShortCipher5/garm-capacity-controller/issues/939) · [Integration review](integration-review.md)

**First, prove that two repositories can share one runner slot without manual replacement.** Run a job for repository A, then B, then A again across two hosts, including a restart. The writer must verify retirement and release the slot before accepting the next reservation. Keep the installed trial on hold pending independent identity recovery and fresh inventory.

## What an operator should be able to do

Select two repositories through one GitHub App, place their eligible workflows in a shared group and see why each job ran or waited. Show how a proposed weight change affects both teams. When a host fills up, explain whether to resize a workflow, change scheduling, recover capacity or commission another server.

Keep execution self-hosted and stock GARM unchanged. Follow the [operator handbook](operator-handbook.md), [commissioning handoff](commissioning-handoff.md), [fleet evidence](fleet-operations-938.md) and [contributor rules](../AGENTS.md). Use isolated fixtures for engineering reviews. This strategy authorizes no infrastructure access, live dispatch, configuration changes, rollout or spending.

## What the evidence establishes

The [integration review](integration-review.md) records source revisions separately from deployed builds. The following assessment uses main at `d489f84f`.

| Evidence | Finding | Next decision |
| --- | --- | --- |
| Source and packaging | [#981](https://github.com/ShortCipher5/garm-capacity-controller/pull/981) merged the console and monitoring work. The final [#982](https://github.com/ShortCipher5/garm-capacity-controller/pull/982) head `09fd555b` included the [#1029](https://github.com/ShortCipher5/garm-capacity-controller/pull/1029) dashboard fix and merged as `5fa50997`. | Keep packaging results separate from proof of runner launch. See the [revision comparison](original-runner-review.md#first-birth-and-the-pilot-record) for [#993](https://github.com/ShortCipher5/garm-capacity-controller/issues/993). |
| Isolated runner exercise | With first-launch permission alone, A1 and B1 retired, then A2 stopped before reservation. With separate standing admission, the fixture recorded three releases and a peak of one slot. Fixed preallocation skips the first launch. | Require [separate approval for successors](successor-handoff.md). Restart, promotion and retirement cannot grant that permission. |
| Interruption and cancellation | The [operator readback](original-runner-review.md#operator-readback-of-interrupted-work) used synthetic console inputs. Earlier writer observations came from a separate exercise. | For [#950](https://github.com/ShortCipher5/garm-capacity-controller/issues/950) and [#994](https://github.com/ShortCipher5/garm-capacity-controller/issues/994), pair journal, queue, charges and console observations across each restart on the same revision. |
| Installed DIR trial | The [last pilot checkpoint](https://github.com/ShortCipher5/garm-capacity-controller/issues/907#issuecomment-8101892892) reported stopped roles and staged certificates. The [renewal procedure](dormant-dir-renewal.md) covers only an unused, generation-one pair. | Resolve [#1033](https://github.com/ShortCipher5/garm-capacity-controller/issues/1033) under [#904](https://github.com/ShortCipher5/garm-capacity-controller/issues/904) before another approved trial. Preserve the original ledger and fences. |

Keep [#948](https://github.com/ShortCipher5/garm-capacity-controller/issues/948) as the single installed DIR record for the [seven checks carried over from #907](roadmap-938.md#seven-installed-checks-from-907). Record the deployed revision, site reference, observation time and independent reviewer for each. Separate fixed allocation, first launch, unattended turnover, concurrent mixed sizes and prepared capacity. [#892](https://github.com/ShortCipher5/garm-capacity-controller/issues/892) tracks ZFS qualification. [#53](https://github.com/ShortCipher5/garm-capacity-controller/issues/53) retains deployment and rollback authority.

## First 90 days

Review Tier 1 scaling first, then Tier 3 metrics and Tier 2 onboarding. The windows below guide reviews. Reuse existing evidence and record the first missing observation.

| Review window | Work to review | Evidence to require |
| --- | --- | --- |
| Weeks 1–2 | Trace the original assignment and interruption in #993 and #994. | Match one job attempt to its reservation, launch, runner, retirement and next placement. Keep unresolved resources charged. |
| Weeks 3–5 | Review [cap-one turnover](turnover/README.md) separately from [priority changes in #998](placement-study.md#preferred-work-and-displacement-998). | Require A1, B1 and A2 without manual replacement. Compare equal and preferred weights on identical arrivals and show displaced work. |
| Weeks 6–9 | Connect [job attribution](workload-review.md) (#1002), [storage pressure](workload-review.md#storage-and-forecast) (#1006) and [operator navigation](console-review/interactive.md) (#1018) on the same workload. | Follow a slow job to the limiting resource, observation age, comparable attempts and responsible role. Identify any gaps between separate exercises. |
| Weeks 10–13 | Review [repository onboarding](repository-review.md) (#1009), [host capacity](server-review/README.md) (#1013) and [disabled recovery](disabled-recovery.md) (#1021). | Distinguish discovery from enrollment and raw hardware from usable slots. Reconcile the recovery copy while keeping it disabled. |

The priority example illustrates why the reviews are separate. In the three-slot simulation for #998, doubling B’s weight cut B1’s wait from 38 seconds to 8 and raised A1’s wait from 9 seconds to 39. Both policies left one job without an eligible route. Review the cost to A before recommending a weight change.

## Subsequent investments

| Window | Operator benefit | Reason to narrow or defer |
| --- | --- | --- |
| 3–6 months | Reconcile prolonged turnover, diagnose slow startup, compare mixed placement and resume server preparation. | Missing timestamps, unserved arrivals or unclear ownership prevent a reliable comparison. |
| 6–12 months | Compare overlapping groups, measured profile changes, maintenance and prepared slot value. | A lower average hides longer waits for another repository or an exhausted reserve. |
| 12–24 months | Review seasonal demand, replacements, recovery handoff and a potential additional host. | Existing profile and scheduling changes meet agreed objectives at lower cost. |

Two dependencies govern these windows. Complete the cap-one evidence in #948 before [mixed-size qualification #951](https://github.com/ShortCipher5/garm-capacity-controller/issues/951) and [host-loss comparison #995](https://github.com/ShortCipher5/garm-capacity-controller/issues/995). For [#1023](https://github.com/ShortCipher5/garm-capacity-controller/issues/1023), a second operator must [rehearse disabled recovery](disabled-recovery.md#second-operator-exercise-for-1023) and record both first and repeat timings before the team commits to a recovery target.

## Module reviews

The owner approved G01–G26 on 15 December 2026. The table summarizes the approved direction for each module. [#939](https://github.com/ShortCipher5/garm-capacity-controller/issues/939) remains the decision register. Values and targets require measurement.

| Module | Approved direction | Review evidence |
| --- | --- | --- |
| [#985](https://github.com/ShortCipher5/garm-capacity-controller/issues/985) Runner lifecycle | G12 · Prove launch from zero and retirement, then unattended turnover under cap one. | [Original runner timeline](original-runner-review.md) |
| [#984](https://github.com/ShortCipher5/garm-capacity-controller/issues/984) Shared scheduling | G13 · Protect long waits in every queue. Show which jobs lose time when another repository gains priority. | [Placement comparisons](placement-study.md) |
| [#986](https://github.com/ShortCipher5/garm-capacity-controller/issues/986) Workflow usage | G14 · Compare measured attempts, duration and failures. Default to recommendations for approval. Require explicit opt-in, limits, monitoring and rollback for automation. | [Timing and sizing](workload-review.md#timing-and-sizing) |
| [#987](https://github.com/ShortCipher5/garm-capacity-controller/issues/987) Fleet health | G15 · Persist, deduplicate and prioritize incidents. Measure misses, duplicates and lead time before external escalation. | [Incident replay](incident-replay/README.md) |
| [#989](https://github.com/ShortCipher5/garm-capacity-controller/issues/989) Repository groups | G16 · Reuse reviewed templates with repository overrides and explicit workflow selection. | [Repository governance](repository-review.md) |
| [#988](https://github.com/ShortCipher5/garm-capacity-controller/issues/988) Servers | G17 · Preview each host’s changes. Automate approved plans with resumable steps and per-host evidence. | [Server review](server-review/README.md) |
| [#991](https://github.com/ShortCipher5/garm-capacity-controller/issues/991) Operator console | G18 · Lead with setup on an empty fleet. Otherwise explain queue constraints, placement, relative priority and who can act. | [Operator walkthrough](console-review/interactive.md) |
| [#990](https://github.com/ShortCipher5/garm-capacity-controller/issues/990) Continuity | G19 · Reconcile to a disabled state first. Verify ownership and authority before resuming, isolate unhealthy hosts and preserve healthy capacity. | [Recovery comparison](disabled-recovery.md) |
| [#992](https://github.com/ShortCipher5/garm-capacity-controller/issues/992) Capacity planning | G20 · Compare unmet demand, hardware, costs, throughput, wait and maintenance resilience. Keep purchases manual. | [Investment study](investment-study.md) |

## Monthly review scorecard

- Reconcile arrivals, starts, cancellations, unresolved jobs and missing observation periods. Show median, 95th percentile and longest wait by repository with sample counts and oldest still waiting.
- Separate measured CPU, memory, storage and inode consumption from reserved budgets. Keep unknown resources charged until authoritative reconciliation. Existing idle runners can accept work after admission stops. Verify drain separately.
- Report workflow revision, matrix leg and historical group coverage. Leave ambiguous samples unassigned. Attribute elapsed intervals only where both observations exist.
- Compare successful runner minutes, retries, failed work, preparation, reserve and unattributed cost. Keep registered stock idle separate from guarded preparation, which defaults to zero with at most one per eligible lane under [#924](https://github.com/ShortCipher5/garm-capacity-controller/issues/924).
- Review G01, G02 and G04 first. Record the strongest counterexample, evidence class and a recommendation to continue, narrow or defer. Store only redacted results in GitHub.
