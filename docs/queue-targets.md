# Queue service targets

In Broker policy, add a queue target to an outer group. An optional GARM repository UUID narrows it. A numeric workflow definition ID further narrows a repository rule. The most specific matching rule replaces the entire default, independent of rule order. A job with ambiguous routes or no approved identity cannot silently inherit another tenant's target.

Save version 1 rules through normal policy review. Use P95 and maximum wait goals between one second and seven days. P95 cannot exceed maximum. A boost requires both an age threshold no greater than the maximum goal and a priority increase of 1–1000. Base plus increase cannot exceed 1,000,000. An omitted target document keeps existing settings. Remove all rules with an explicit empty rules list.

## Planning

Start in reporting mode. Freeze the queue preview and inspect displaced jobs and unknown ages. The preview compares fixed requests with the same retained charges. It uses exact reported queue ages. The DIR planner has stock creation time and uses stock job age for scheduling only. Queued time may differ.

Opt in to promotions explicitly. Each reserved pool offers one soft slot to demand matching its rule. Other work may borrow it. At policy save, the writer checks the whole set against the configured fleet, single-host templates, concurrent lane mode, group and profile quotas, physical dimensions, heavy limits and runner ceilings. A slot cannot be promised twice. Remove slots before reducing related ceilings. Current observations, workflow allowlists, outstanding charges and admission can still block any placement.

Thirty-minute aging remains first. Then reserved matches take precedence, followed by group priority and weighted share, target priority plus one bounded boost, and ordinary repository and pool ordering. Reassignment keeps covered jobs. These preferences apply to new queued DIR proposals. Existing preparations, idle matches and active work are unchanged. Disable promotion and save a fresh revision to stop target preferences. No execution guarantee, purchase, registration or external notification follows.

## Reports

Enable [operational reporting](operational-reporting.md). Read Queue service targets in Reports or GET `/admin/api/v1/queue-targets` with dashboard read authority. The approved job feed and current commissioned routes supply identity. The decision archive adds competing proposals and refusal evidence. Only valid higher-confidence estimates can warn about a possible future maximum breach.

The waiting snapshot is separate from UTC start-month cohorts. History retains up to 2048 distinct observed starts, keyed by source, repository, workflow, run, attempt and job in the private site-specific report directory. Backfilled starts use the rule at first assessment. Later revisions do not rewrite them. Only exact observations enter the nearest-rank P95 and maximum. Wait seconds round up. Observed lower bounds can establish an excess but cannot prove compliance. Excess sums known seconds beyond the maximum across jobs. Partial history, unmatched observations and missing timing limit coverage. Investigate the original job and charges before changing policy.
