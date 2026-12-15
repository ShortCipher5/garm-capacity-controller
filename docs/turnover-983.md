# Unattended runner turnover · local evidence

[Strategy](fleet-strategy-983.md) · [Installed record #948](https://github.com/ShortCipher5/garm-capacity-controller/issues/948) · [Operator handoff](commissioning-handoff.md)

## First runner and successor · #993

The [continuity regression](../internal/tier1writer/turnover_continuity_linux_test.go) starts with two commissioned scopes, zero allocations, two repositories, two host journals and a shared cap of one. Rollout policy stays fixed throughout each case. No marker or eligibility change separates the jobs.

| Local code and initial scope | Last verified transition | First missing transition |
| --- | --- | --- |
| Main `6b55b452`, prospective-only input | Queue and workflow observed. This version has no prospective admission contract. | A1 reservation refused. No allocation. |
| Main plus the changes in #982 `400a1a4`, prospective-only | A1 and B each released and sealed on their first host epoch. | A2 reservation refused on epoch two. No third allocation. |
| Main and the same isolated #982 combination, full admission from startup | A1, B, A2 each reached original release and journal seal. One slot maximum and zero remaining charge. | No missing transition in this local path. |
| Installed candidate | Controlled by CJ under #948. This exercise read no installed evidence. | Verify against the existing site record. |

After the comparison, #982 advanced to `5dd1ba91` with dashboard fix #1029 `3c7d522e`. Every changed Go file in that head matched the isolated #982 copy byte for byte. The source comparison establishes compatibility for this exercise. It does not establish packaging or installed status.

The [stock demand reader](../internal/laneprovision/demand_garm_linux.go) follows the source job and its approved workflow definition. The active plan selects an eligible route. The [writer reservation](../internal/tier1writer/guarded_dir_lane_reserve_linux.go) binds repository, workflow, job, host, pool, request and epoch before allocation. The [provisioner](../internal/laneprovision/lane_linux.go) persists each attempt, resumes the same original and verifies release before seal. The writer and both local journals reopen after A1 staging and promotion, before grant issuance. A loaded race build initially reached A2 with a stale planning snapshot. The fixture now begins a fresh reconciliation barrier after each verified seal and collects a new bounded host inventory before the next demand. The one-minute planner limit remains unchanged. The installed observer must continue supplying fresh snapshots.

The [disposable host adapter](../internal/tier1writer/unattended_fixture_linux_test.go) uses local TLS, the real SQLite ledger and stock provider request paths. It synthesizes the owner, GARM, GitHub and storage responses. Each original CREATE loses its acknowledgement. Recovery requires exactly one fixture start. The fixture matches runner name and ID to the original job and attempt, samples the allocation, replays the same completion, withholds the storage receipt, then supplies matched retirement evidence and replays the release. No guest or real workflow runs.

### When a successor remains held

The prospective mode in #982 authorizes only the first epoch and its verified promotion. Continuing with that scope alone cannot authorize epoch two. The writer operator and host custodian must independently verify the full host admission requirements before relying on replenishment. Approval and installed evidence remain separate.

Repeated generic refusals reach the provisioner's configured attempt bound. With an eight-attempt fixture the new diagnostic retained `phase=reserving`, `attempts=8` and `last_failure=lane_reserve_refused` through restart. The lane digest distinguishes pools on the same host. Older journals and interrupted RPCs can have an unavailable cause. An exhausted journal stays held even if the underlying policy later changes.

Compare the original lane ID, epoch, writer operation and any allocation, custody and fence records. Preserve the journal and all unresolved charges. A generic refusal does not establish whether an earlier request committed. Do not clear the journal, substitute a runner or bypass the retry bound. A future distinct, authenticated pre-mutation response could identify an ineligible successor without spending ambiguous-operation retries. That contract must account for earlier committed requests.

## Cancellation and interruption · #994–995

The [interruption tests](../internal/tier1writer/turnover_interruption_linux_test.go) remove A from the demand feed, queue B and restart the writer. Withdrawal is the observable effect of cancellation. It cannot certify the job's terminal outcome or the absence of resources.

| Interruption | Observed result |
| --- | --- |
| Before reservation | B can reserve. No allocation for A. |
| Lost reserve or attach reply | A remains reserved. B cannot allocate. |
| Grant before start, withheld broker commission, or lost CREATE reply | A retains one charged slot. B cannot allocate. A replay after an ambiguous launch cannot dispatch another start. |
| Retirement without storage receipt | A stays charged across restart. B proceeds only after A's verified release. |
| Heavy host with missing retirement evidence | The heavy original retains 3,000 mCPU, 4,096 MiB RAM and 8,192 MiB disk. A separately funded small job can run and release. Heavy proof then returns every dimension to zero. |

The mixed case loses the terminal storage observation, with the writer still reachable after restart. It does not exercise physical host loss. Compare the existing `TestUnattendedMixedSizeSlotsTransferExactCharges` with both jobs active. These cases leave the blocked originals intentionally unresolved when no positive proof is supplied. No cancellation-only release is implied.

## Bounded endurance · #996

The [100-arrival model](../internal/tier1writer/turnover_endurance_linux_test.go) uses the production broker and persisted lane state machine with synthetic reserve, host, runner and terminal effects. Ten bursts each supply ten distinct demands and two duplicate deliveries. The first decision of each burst excludes the large host. The simulated workload includes short and heavy jobs, unequal weights, an interrupted reservation reply, repeated drives, restart before seal, delayed terminal evidence, duplicate release and an hour of empty virtual time between bursts.

| Arrivals | Reservations | Modeled launches and assignments | Completed | Cancelled | Retired and released | Unresolved | Duplicate starts | Peak charged |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 100 from 120 deliveries | 90 | 90 | 80 | 10 before admission and 10 during execution | 90 | 0 | 0 | 1 |

| Repository | Starts | Median wait | P95 | Maximum |
| --- | --- | --- | --- | --- |
| A, weight 1 | 45 | 10 s | 20 s | 20 s |
| B, weight 2 | 45 | 31 s | 51 s | 51 s |

These are virtual waits under the fixture's simultaneous arrivals, durations and availability. Weight alone does not guarantee lower waits when there is a single slot and no active share at the next decision. The ledger checks each prefix. This is a synthetic exercise of scheduling and journal continuity, with the separate three-job regression providing writer and receipt coverage.

The writer fixture uses retry attempt two. The endurance model exercises repeated deliveries and operation retries. Prepared backing and eligible stock idle remain separate cases in `TestPreparedOriginalRequiresPositiveProofAndExactDemand` and `TestJobPlanMatchesIdleOnlyOnce`. Guarded idle remains disabled. Neither packaging nor installed endurance follows from these local results.

## Reproduce locally

Use Linux, the pinned Go toolchain, CGO and a private temporary directory. In a disposable checkout of the candidate run the following.

```sh
go test ./internal/tier1writer -run '^TestTurnover(WithoutChangingAdmission|InterruptedDemand|MixedHostLoss|HundredArrivals)$' -v
go test ./internal/laneprovision -run '^Test(RetryDiagnosticSurvivesRestartWithoutReset|LaneRetryBudgetExhaustsAndSurfaces)$'
```

For the comparison, apply only the diff from #982's merge base to its verified head in another disposable copy lacking that fix. Run the continuity test there. Preserve the independent baseline and skip already integrated changes. No installed service, deployment, credentials or dispatch is required.
