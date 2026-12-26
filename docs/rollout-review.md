# Rollout and upgrade review

Use **Readiness and continuity → Site rollout record**. Start with the
[seven inherited checks](roadmap-938.md#seven-installed-checks-from-907),
the [original runner record](original-runner-review.md) and any newer
evidence under #904, #948, #892 and #53. Pin each evidence reference to
the exact build, reviewer and observation. Record version and behavior
configuration together, including an image digest alias and the storage
driver revision. A different topology includes a changed physical binding.
Keep fixed, first birth, turnover, concurrent and idle trials distinct.
For multi-host evidence enter one row per participating host with the
shared evidence reference. Preserve the earlier failed checkpoint.

Private notes contain aliases, outcomes and references. Export them only
to private storage. Encrypted browser plans expire after seven days.
Importing the earlier seven-field format preserves the record but leaves
host, versions and checks unknown. Missing versions require investigation.
No note enables a writer. The production decision stays with #53.

## Worked example for #976 and #1022

Source baseline ffcc47a2. These are fictional hand-worked observations, in
the order of the seven checks below. O means observed for that exact scope,
B means blocked and ? means missing. References such as N1-3 identify the
third check of record N1. A reference requires independent inspection.

| Record | Site / host / backend / topology | Mode | Release | UTC date | Reviewer | Outcome | Decision |
| --- | --- | --- | --- | --- | --- | --- | --- |
| N1 | North / H1 / DIR / pair | On demand | R1 | 2026-12-01 | Ada | O O O ? ? O B | Historical. Recovery blocked |
| N2 | North / H1 / DIR / pair | On demand | R2 | 2026-12-06 | Bea | O O ? ? ? ? B | Console revision. Inspect original evidence and recovery gap |
| N3 | North / H2 / DIR / pair | On demand | R2 | 2026-12-06 | Bea | O B ? ? ? ? ? | UI reviewer investigates H2 separately |
| S1 | South / H3 / ZFS / single | Fixed | R1 | 2026-12-02 | Cy | O ? ? ? ? O ? | Historical. No turnover proof |
| S2 | South / H3 / ZFS / pair | Fixed | R2 | 2026-12-07 | Dee | B ? ? ? ? ? ? | New topology. Custodian checks isolation under #892 |

All remain paused. N1 is relevant to N2, never to N3 or S2. Comparing S1
to S2 requests separate topology evidence. A same-day contradictory record
stays beside the earlier outcome for review.

For the following independent comparisons hold site, backend, host,
topology, mode and other versions fixed. Begin with version 1 for every
component. Compare a release with only Console 2 (N2), only Writer 2
(changed reservation behavior), or only Storage 2 (changed snapshot and
cleanup semantics). Retain means retain existing observations for review.
A gap stays a gap. Review the latest independent proof before proposing
any separately authorized physical repeat.

| Criterion | Console 2 | Writer 2 | Storage 2 |
| --- | --- | --- | --- |
| Install / upgrade | Inspect display and retain | Verify writer isolation and challenge | Check storage binding and upgrade |
| Management | Review UI roles and displayed readback | Recheck limits and lost replies | Retain management observations |
| Original turnover | Retain | Reconcile original reservations and releases | Recheck retirement proof before reuse |
| Concurrent sizes | Retain | Verify atomic sibling holds | Recheck physical disk floors |
| Prepared and idle | Retain | Reconcile charges through withdrawal | Verify staged resource cleanup |
| Measurement | Check presentation and retain | Recheck original identity correlation | Retain observer evidence |
| Disabled recovery | Retain | Verify fencing and durable receipts | Repeat isolated restore for snapshot compatibility |

A missing dashboard field requires a display review only. A changed
component requires a reviewer to determine whether the recorded behavior
is affected. None of these comparisons establish installed readiness.
