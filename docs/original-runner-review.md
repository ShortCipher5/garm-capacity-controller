# Following one reserved runner through restart

## First birth and the pilot record

This is the source reconciliation for #993 and the operator readback for
#950 and #994. The earlier fixture results below belong to the cited
revisions. No new test, host observation or hosted result is claimed.

| Revision | Evidence examined | What it establishes |
| --- | --- | --- |
| [400a1a4d](https://github.com/ShortCipher5/garm-capacity-controller/commit/400a1a4ddbc461276d9d71b5cbf16e0cbab38fcc) | Initial #982 source | A commissioned prospective peer can reserve epoch one without manually granting full eligibility. The exact promoted route is required before grant. |
| [09fd555b](https://github.com/ShortCipher5/garm-capacity-controller/commit/09fd555b214baaf25edc8b99595d292457662aeb) and merge 5fa50997 | Final #982 with #1029 | The first-birth writer, reserve, rollout, provider and turnover fixture files match 400a1a4d. Dashboard changes are separate. The [combined local packaging report](https://github.com/ShortCipher5/garm-capacity-controller/issues/985) covers the gateway, writer, provisioner and web assets. Hosted qualification remains unassessed. |
| [06421e03](https://github.com/ShortCipher5/garm-capacity-controller/blob/06421e038f8ffa714085434b52f12110051ea95f/docs/turnover-983.md) | Independent synthetic comparison | A1 and B1 sealed under prospective policy. A2 stopped before reservation. With standing admission from startup, three matched releases and peak one. Fixed preallocation would bypass first birth and is excluded. |
| 1fb86b1e and a3ce5792 | Main before this review | The #982 first-birth regression and original launch path remain. #1032 supplies a protected two-job coordinator. #1033 adds a limited offline credential transition. Neither supplies a physical A1, B1 or A2 observation. |
| [5d4f025c](https://github.com/ShortCipher5/garm-capacity-controller/commit/5d4f025c6f26221ae6fe5c9b75e0542466f3f14e) and this integration | Reviewed functional changes from the pilot branch | Reconcile attached and grant-backed capsules, restrict the grant to the attached job, distinguish an unapproved successor and retain earlier uncertain demand even across a later refusal. No new standing authority. |

### Original A1

Read [the two-host exercise](../internal/tier1writer/unattended_turnover_linux_test.go)
with [StartJob](../internal/tier1writer/unattended_fixture_linux_test.go),
[the exact job observer](../internal/tier1writer/guarded_dir_turnover_linux_test.go)
and [the continuity comparison](https://github.com/ShortCipher5/garm-capacity-controller/blob/8c446b40f86cfc12df06327ac38d2457152e48dc/internal/tier1writer/turnover_continuity_linux_test.go).
The fixture supplies the onboarding marker and signed prospective scope.
It leaves full eligibility off for the first two births.

| Transition | Correlation and refusal |
| --- | --- |
| Demand → reservation | Job 91, repository A, run 191, attempt 2. No route at startup. A pause, drain or foreign poll cannot allocate. The selected host records one epoch-one reservation with the original workflow, repository, pool and request key. |
| Staging → promotion | One physical fixture allocation matches that key. The writer verifies the promoted owner against the original onboarding hash. Changed route, hash or repository is refused. |
| Restart before grant | The writer and both independent journals reopen. The group still carries one slot, with one attached original and the original reservation. No second placement. |
| Launch | The dynamic grant targets the attached job. CREATE loses its reply. Readback recovers the original handle with one fixture start. The running original carries the staging request. A protected commission receipt is required. |
| Assignment | The authenticated synthetic completion matches job 91, the same attempt and workflow, runner 123 named `runner-original`, and the original allocation. The ledger retains the assignment from the exact completion. This is retrospective assignment evidence. No independent live start timestamp was measured. |
| Retirement | Withhold storage proof and the lane remains consumed. Job 92 on B cannot take the slot. Supply proof and duplicate retirement returns the same release. The host journal seals. B can now run on its own first epoch. |
| Successor | Under the same prospective-only rollout the first missing transition is A2 reservation at epoch two. The host custodian and writer operator must supply separate standing approval. A waiting successor cannot outrank an eligible sibling or reset an earlier uncertain operation. |

The [latest recorded pilot checkpoint](https://github.com/ShortCipher5/garm-capacity-controller/issues/907#issuecomment-8101892892)
reports inactive roles and staged public material. First missing installed
evidence is the authorized recovery and fresh paired inventory, before any
new job. The independent site reviewer owns this check under #904 and #1033.
The [seven installed checks](roadmap-938.md#seven-installed-checks-from-907)
remain open under #948. Keep fixed stock evidence separate. No repeat
dispatch or change of the installed candidate follows from this review.

## Queue withdrawal and uncertain results

The [prior interruption exercise](https://github.com/ShortCipher5/garm-capacity-controller/blob/8c446b40f86cfc12df06327ac38d2457152e48dc/internal/tier1writer/turnover_interruption_linux_test.go)
models cancellation by withdrawing job 91 and presenting 92 after restart.
It establishes what the writer retained. Withdrawal alone supplies no
terminal GitHub event. The last column maps those records to the current
Overview code, without claiming a browser replay.

| Before interruption | Final writer state after reconnect | Queue and next actor |
| --- | --- | --- |
| A withdrawn before reserve | No A original. One reservation for B. | B can proceed. Provisioner checks the reservation. |
| Reserve acknowledgement lost | A reserved, one charged, no physical allocation yet. | B waits. Provisioner matches the original operation ID and journal. |
| Attach acknowledgement lost | A reserved, one allocation. | B waits. Provisioner verifies the same attached generation against inventory. |
| Granted before launch | A consumed, one charged. | B waits. Allocator verifies the grant link and stock readback. |
| Commission withheld | A charged, zero starts. | B waits. Provider verifies the original protected commission. |
| CREATE acknowledgement lost | A charged, one physical start even after replay. | B waits. Provider recovers the original handle. The observer checks assignment. |
| Retirement missing storage proof | A remains charged. With positive matching evidence A releases once and B obtains one allocation. | Custodian verifies retirement. Provisioner checks the seal before the next epoch. |

In **Overview → Recent allocation receipts**, compare the request key,
committed reservation operation, original size and stock request. An observed
start alone cannot confirm assignment. The runner ID appears after the
original digest, repository, workflow and job match. A conflict requires
writer review. Compare the release receipt and live sizes separately. A
missing row outside the 20-entry window is inconclusive. The provisioner
also reports the host, lane, epoch, phase, attempt count and last classified
failure on exhaustion. Preserve the journal and all held charges.

## Operator readback of interrupted work

Source review of `4078258b` found a display inconsistency. Two nonempty
receipt fields could produce a verified message even with conflicting
assignment evidence. Maintenance and shift comparison also relied on a
release ID alone. In `f0ecf413`, the console correlates the writer state,
reservation operation, epoch, staged allocation, stock request, original
digest and terminal receipt. Conflict, missing evidence or a mismatch
leaves the result unresolved. A physical retirement can precede any
observed job assignment. It does not establish the job outcome.

I inspected the actual Overview component in an isolated browser during
this change, using synthetic inputs corresponding to the matrix above.
Each reservation used one CPU, 2,048 MiB RAM, 4,096 MiB disk and one slot.
Job 93 on a separate host remained visible with runner 126 and run 82,
attempt 1. The inputs supplied the queue decisions and resource totals.

| Input and expected boundary | Observed operator view |
| --- | --- |
| Withdraw 91 before a reservation | No 91 receipt. Job 92 reserved alongside 93. |
| Reserve 91, with attachment uncertain | One reservation at epoch 2. Job 92 refused on shared capacity. Provisioner directed to the journal and attachment. This row alone cannot distinguish the two lost acknowledgements. |
| Link grant, then record stock request | The count changed from one reserved to one consumed. Allocator directed to the grant, then provider directed to CREATE and START readback. No launch inferred from a lost reply. |
| Record start, then assignment | Start left assignment unconfirmed. The next input displayed runner 123, run 81 and attempt 2. |
| Observe cancellation and withhold retirement | Job 91 remained consumed. Custodian directed to deletion and storage evidence. Job 92 still waiting. |
| Supply a conflicting stage, then a different original in the receipt | Both read as unresolved despite the writer state reading released. The writer operator owns reconciliation. |
| Supply a matching retirement and the next reservation | Job 91 showed a matching receipt and seal guidance. Job 92 showed one reservation. Job 93 remained assigned. |

The final copy edit removed duplicate conflict guidance. The ledger, writer
and web bundle compiled. In the private shift report, labels come from the
current view only. Changed version hashes across the upgrade require
review even if the underlying runner did not change. A missing request
from either window remains unresolved.

**Still open under #950 and #994.** These display observations are separate
from the historical writer exercise. Pair the writer journal, charged totals,
queue and console on the same build immediately before and after each actual
restart. Record the host allocation count, physical starts, seal, single
release and first permitted reuse. The automated writer fixture was skipped.
No installed run or new writer replay is claimed.

## Quiet periods and retries

The [recorded endurance model](https://github.com/ShortCipher5/garm-capacity-controller/blob/06421e038f8ffa714085434b52f12110051ea95f/internal/tier1writer/turnover_endurance_linux_test.go)
uses a deterministic sequence. Each of ten bursts delivers ten distinct jobs
and two repeated observations. One withdrawal precedes admission. Every
burst therefore has nine reservations, one cancellation during execution
and eight completions. After burst number N the closed prefix has 9N releases
and 8N completions. During an unresolved reservation the difference between
reservations and releases is one. The model associates each epoch with one
demand, withholds terminal evidence, reopens the journal and rejects the
next epoch before sealing. Each empty hour ends with zero charges.

[The reported result](https://github.com/ShortCipher5/garm-capacity-controller/issues/996)
has no divergent prefix, 90 releases, zero duplicate starts and zero
outstanding charges. The 45 starts per repository have median, P95 and
maximum virtual waits of 10, 20 and 20 seconds for A and 31, 51 and 51
seconds for B. The simulation uses modeled host effects. Real endurance,
mixed-slot host loss and recovery timing remain separate.

The [current scheduler replay](turnover/README.md) includes a per-event CSV and a separate ending with missing evidence.
