# Site-loss eligibility study

After the [disabled recovery comparison](disabled-recovery.md) and the
[upgrade review](rollout-review.md), open **Readiness and continuity →
Rehearse a site outage**. This is an isolated synthetic counterfactual for
#1024 based on 926644f3. It changes no routes. The jobs stay queued so each
interval measures independent eligibility, without assuming dispatch,
successful execution or spare capacity after another job is placed.

## Default 40-minute window

North has three equivalent slots after reserves and two original charges.
South has two free slots. The hand-worked timeline uses minutes elapsed
since loss of North.

| Minute and evidence | Retained in North | North slots usable | Original eligibility |
| --- | --- | --- | --- |
| 0, sequence 4, site lost | 2 | 0 | A1 stranded, B1 eligible in South |
| 2, C1 arrives | 2 | 0 | C1 eligible only in South |
| 4, A2 arrives | 2 | 0 | A2 needs two slots in North and is stranded |
| 10, sequence 6, visibility | 2 | 0 | No change pending inventory and ownership |
| 10.5, delayed sequence 5 | 2 | 0 | Ignore stale report of N2 retirement |
| 20, sequence 7, reconciliation | 2 | 1 | A1 eligible, B1 has both routes, N2 uncertain |
| 30, sequence 8, N2 retirement proof | 1 | 2 | A2 eligible, N1 remains charged |

A has no eligible capacity for 20 minutes. Its total is 20 + 26 = 46
stranded job-minutes. B and C both lose zero minutes. With an additional
approved South route **only for A1**, A loses zero whole-repository
minutes and still loses 26 job-minutes for A2. Giving the route only to
A2 instead leaves 4 whole-repository minutes and 20 job-minutes.
With a single free South slot the latter route has no benefit. The larger
job never fits there. No job moves or inherits another workflow's scope.

Continue investigating an additional route for the affected workflow if
the receiving site has enough independently verified capacity. Defer
service commitments until the second operator exercise under #1023.
Visibility alone never proves recovery, and deployment stays under #53.
