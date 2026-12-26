# When an older job can take the next slot

On top of `6f389614`, I used the Linux simulator with networking disabled and compared the [42 decisions](decisions.csv) by hand. Each pair uses the same arrival times and planner instant before and after closing and reopening a disposable SQLite ledger. The production ledger reader and job planner supplied the charges, group headroom, ranks and proposals. This is a scheduling study with synthetic observations. It issues no grants and makes no claims about installed service restarts, actual assignments or elapsed execution.

```sh
capacity-sim --queue-study < docs/queue-study/scenarios.json
```

The [input](scenarios.json) accepts up to 32 policies and 64 KiB. Specify 1–7 parent slots, Build and Quick group weights from 0 to 1,000,000, an optional location for a retained Quick charge (`small` or `large`), and 1–60 ages from 60 through 14,400 seconds. Each age is a separate opportunity for the same backlog. No earlier proposal enters a later decision. Discard partial output on an error.

## The queue

The large server has four cores, 8 GiB RAM, 16 GiB disk and four slots. The small server has three cores, 6 GiB RAM, 12 GiB disk and three slots. One small job uses one core, 2 GiB RAM, 4 GiB disk and one slot. A heavy job uses all four cores and corresponding memory and disk on the large server, in one slot.

* The Build group contains a synthetic heavy repository representing the Koryun workload. H0 arrives at second zero and H1 at second one. Both use the large server.
* The Build subdivision has one retained small runner on the small server and a one-slot limit. Its job S arrives one second before H0. The subdivision must respect both its own and its parent's limits.
* Quick has a four-slot limit. One retained Quick runner occupies the indicated host. A new small job eligible on the large host arrives every 60 seconds, with repository priority five. All other repository priorities are zero. All repository weights are one.
* Both outer groups have equal priority. With zero group weights the repository order applies directly. With any positive group weight, each zero weight counts as one. The weighted group share comes before repository priority. At 30 minutes, oldest eligible work takes precedence in this priority-enabled policy.

## Expected order and observed proposals

Q means Q001, Q002 and Q003, the three oldest Quick jobs. Rank zero in the CSV means the pool was excluded. All seven scenarios matched the order below on both reads.

| Scenario | Build / Quick weights | Retained Quick host | Build slots | H0 age 1,799 s | 1,800 s | 1,801 s | Explanation |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| 1 | 0 / 0 | Small | 2 | Q | H0 | H0 | Quick priority wins until aging |
| 2 | 0 / 2 | Small | 2 | Q | H0 | H0 | Quick share is 1/14 and Build share is 1/7 before aging |
| 3 | 2 / 0 | Small | 2 | H0 | H0 | H0 | Build share is 1/14. Giving it weight two displaces three eligible Quick proposals at 1,799 s |
| 4–5 | 0 / 0 and 0 / 2 | Large | 2 | Q | Q | Q | The large host has three free cores, 6 GiB RAM and 12 GiB disk. H0 cannot combine headroom across hosts |
| 6–7 | 0 / 0 and 0 / 2 | Small | 1 | Q | Q | Q | The subdivision's charge consumes the only parent slot |

The initial capture followed a fresh empty inventory, policy save and another reconciliation. The reopened ledger received no replacement configuration. A new barrier preceded a fresh synthetic host inventory omitting the two previously observed runners. Policy revision stayed at one, the reconciliation epoch advanced from two to three and both runners changed from running to unknown. They still consumed two slots. The subdivision had zero free slots even where a small job physically fit. Quick had three. The parent retained one free slot in scenarios 1–5 and zero in 6–7. No proposal exceeded the ceilings or displaced a charge.

The maximum wait among proposed jobs was 1,801 seconds for H0 and 1,741 for a Quick job. S was still waiting at 1,802 seconds. There is no finite completion bound for work blocked by the retained charges. No ordering discrepancy appeared. Keep defaults unchanged. For fragmentation, compare moving future small work to another eligible route or preserving the sole heavy fit. For a group ceiling, review the retained originals before considering a limit change. Weight changes alone cannot make an ineligible job fit.

Use [the decision and draft walkthrough](../policy-decision-review.md) to inspect the recorded candidate and compare a proposed policy before saving. The [duration comparison](../placement-study.md) separately shows a small job delaying H to 1,819 seconds. Consider a [prepared slot](../preparation-cost.md) only after reviewing displaced demand. Keep stock registered idle separate. No automated tests or CI ran for this review.
