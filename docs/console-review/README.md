# Delayed workflow and operator continuity

See the [subsequent timed, interactive review](interactive.md) for the keyboard, incident and handoff comparisons.

Review of the console changes on 938de9bd. These are isolated, static renders of Triage and Daily with the application stylesheet. No running fleet, credentials, network reads or permission grants. The profile comparison is independent per route.

| Snapshot | Desktop | Narrow | Expected and observed |
| --- | --- | --- | --- |
| Quiet | [1280](quiet-1280.png) | [390](quiet-390.png) | Two small budget fits on A, no positive queue observation. No monitor attached. |
| Constrained | [1280](constrained-1280.png) | [390](constrained-390.png) | Job 31 waiting nine minutes, two charged of two, one held. 6144 MiB free in the ledger gives no additional fit. |
| Disconnected | [1280](disconnected-1280.png) | [390](disconnected-390.png) | Health unverified, no timing, no capacity read. No assertion of an empty queue. |

## Walkthrough

1. From Overview tab to Investigate oldest. Enter pins sample / R / W / 5 / attempt 1 / job 31. Read the decision age separately from the workflow and ledger times. Compare the recorded decision with [policy evidence](../policy-decision-review.md) and measured use in the job archive.
2. A host eligibility refusal leads to the repository operator and commissioning for mapping checks. A host runner limit leads to the capacity operator and proposed limits. An occupied lane leads to the writer operator and [original retirement](../original-runner-review.md). A missing match requires fresh reads. A decision alone cannot approve changes.
3. Follow the role link, then use Return to workflow review and Return to filtered queue. A revision change warns about the current mapping. A vanished job stays unresolved and the original draft remains separate. A new arrival cannot replace the selected identity. The job phase and route filter remain local.
4. Tab through server rows, expand an incident and move to the draft comparison. Native controls expose focus and utilization has text. If a focused queue, incident, policy or server control is removed, the overview announces the fallback. Prior [keyboard exercise](https://github.com/ShortCipher5/garm-capacity-controller/blob/06421e038f8ffa714085434b52f12110051ea95f/docs/strategy-review/README.md) is separate. These static renders alone do not establish keyboard or timing results.

## Two readers

An isolated source used alias east, R / p / small at mapping revision 1. The destination resolved p only with the same alias and current mapping. Alias west, an empty repository list and revision 2 each returned unavailable. The destination reads its own summary. Back first checks the original mapping and connected control, then falls back to the route list. The alias cannot authenticate a site.

Named views save filter digests and a short local alias only on request. For east, choose R, G, small and 15 minutes. The constrained decision matches that window. A west origin has separate storage and a distinct origin digest. Removing R leaves no candidate for the saved digest. A window with no recent decision is also unavailable. Reset clears route storage. This is a source review of saved-view scope, separate from the mapping comparison above.

## Private shift comparison

At 21:07:52 UTC a synthetic operator selected incidents 1 and 2 on A, queued job 31 and an outstanding owner decision. After JSON round-trip a separate 21:08:51 read reported recovery for 1, missing and unresolved for 2, changed to running for 31, and new or previously out of scope for B's incident 3 and A's recurrence 4. An unavailable monitor changed every incident result to unverified. No false recovery in these reads. Manual notes saying "A recovered" would miss both the vanished original and the recurrence. Identity labels were available only from the destination. Preserve the original receipts independently.

With a 15-minute digest the first three warnings became two groups, A (1, 2) and B (3). The two critical events remain explicit through quiet hours even with 1 acknowledged. After recovery the groups were B (3) and A (4). One fewer initial summary, zero hidden underlying events. The preview sends nothing. See the subsequent interactive comparison for elapsed times. Continue local use and defer external delivery.
