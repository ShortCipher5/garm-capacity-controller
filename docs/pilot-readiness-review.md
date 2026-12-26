# Readiness before an installed attempt

Open **Readiness and continuity → Review independent prerequisites**. Refresh
the overview, capacity and commissioned scope reads. All checks use the
existing read-only projections. The report does not provision a host, change
a pool, issue a grant or request a workflow. A refresh compares with the
previous snapshot. Choose **Remember comparison in this tab** to keep a
particular attempt as the reference across several refreshes.

The table includes the responsible role and next action. A missing row
becomes unconfirmed. Missing current inventory or history cannot establish
an empty site. The last available observation stays visible when a source
drops out. Release, image and workflow authority need independent records
under #904. No displayed state supplies a readiness approval.

### Two fictional consecutive reports for #949

Source review started on 6dc157f1. This hand-worked example uses a single
private tab. Exported references are stable in that tab and reveal no names,
URLs, repository IDs or host IDs. Times below are UTC on the same fictional
day. Each report shows every independent fault in one pass.

| Reference and scope | 09:00 observation | 09:15 observation | Reviewer and next action |
| --- | --- | --- | --- |
| R1 Site | Blocked, inventory held | Observed after blocked, writer reports ready | Writer operator confirms the new barrier and complete inventories |
| R2 Release | External, no time | Unchanged | Site reviewer matches the build digest |
| R3 Image | External, no time | Unchanged | Host operator verifies signed boot evidence |
| R4 Server | Blocked, stale inventory | Still blocked, last observation 08:40 | Host operator restores the reader |
| R5 Server | Observed, healthy | Now blocked, new claims paused | Host operator checks the maintenance decision |
| R6 Pool | Blocked, stock disabled | Still blocked | GARM operator checks the reviewed mapping |
| R7 Repository | Observed | Unconfirmed, last observation 09:00 | Repository owner confirms membership after the row disappeared |
| R8 Workflow | Dependent, no route read | Still dependent | Repository owner obtains current commissioned scopes |
| R9 First allocation | Unobserved, empty history | Unobserved, empty history | Site reviewer awaits a separately authorized original |

The first view has three independent blockers. The second resolves one and
adds one. Neither has a proven first launch. If the history source becomes
unavailable, R9 changes to dependent instead of reporting zero launches.
The observations are illustrative and carry no installed qualification.
Use [the original runner review](original-runner-review.md) and the
[seven installed checks](roadmap-938.md#seven-installed-checks-from-907)
for the remaining evidence.
