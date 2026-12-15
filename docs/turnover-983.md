# Unattended runner turnover · local evidence

[Strategy](fleet-strategy-983.md) · [Installed record #948](https://github.com/ShortCipher5/garm-capacity-controller/issues/948) · [Operator handoff](commissioning-handoff.md)

## First runner and successor · #993

The [continuity regression](../internal/tier1writer/turnover_continuity_linux_test.go) starts with two signed birth scopes, zero allocations, two repositories, two journals and a shared ceiling of one. Main `5fa50997` integrates #982 and #1029. The local comparison below supersedes the earlier test on `400a1a4d`.

| Scope | Last verified transition | First missing transition |
| --- | --- | --- |
| Pre-#982 main `6b55b452`, prospective only | Workflow and queue observed | A1 refused before reservation |
| #982 with prospective only | A1 and B1 released and sealed. After writer restart the candidate still holds A2 without burning attempts. | A2 needs independent standing admission before reservation. |
| Full admission from startup | A1, B1 and A2 each released and sealed. Peak one, final charge zero. | No missing fixture step. |
| Separate approval after the A2 hold | Ten additional polls cannot authorize A2. With a separately supplied full fixture configuration for A only, restart and fresh observation, A2 on epoch two seals on the existing journal. | Installed scope, evidence and approvals remain under #948. |

### What changes at promotion

[Birth scope](../internal/admission/dir_birth_scope_linux.go) pins one original. [Rollout](../internal/tier1writer/guarded_dir_rollout_linux.go) makes prospective and full flags mutually exclusive. For initial reservation the authenticated peer, request key, allowlists, pool, controller, group, repository, signed commission, fresh ownership, demand and plan must agree. Promotion adds actual owner and scope to the activation. Pending birth ends. The signed original remains available for exact recovery. [Route authorization](../internal/tier1writer/guarded_dir_linux.go) verifies that promoted original against its onboarding hash, policy pins, custody and fence. Release never changes the rollout file. A successor has a new epoch, operation, job and request key. It cannot be an identical committed replay.

The [host completion and writer review procedure](successor-handoff.md) separates obtaining the three live checks, completing setup and authorizing the reviewed rollout. The original host commissioning check accepts the matching completed setup on the same boot. A changed host boot calls for renewed evidence. Neither a daemon restart nor loading a restored database creates authority.

### Production reconciliation

[Writer startup](../cmd/capacity-tier1-writer/guarded_dir_inventory_linux.go) starts the [inventory loop](../internal/tier1writer/guarded_dir_inventory_linux.go). It closes previous readiness first, collects managed stock and every configured physical reader after a durable barrier, then commits the bounded inventory against that fence. After each collection finishes it waits half the smaller of the observation age and one minute. A release does not synchronously cause a refresh. Failed observations hold admission until another complete pass. The [planner](../internal/brokerinput/lane_selection_linux.go) independently limits age to one minute. A conflicting plan must reselect fresh work. No timeout releases a charge.

The continuity case calls this production refresh with a local stock TLS endpoint and simulated physical readers at each decision boundary. It replaces the earlier handcrafted empty inventory. It exercises actual barriers and commit checks without waiting on a wall clock. The fixture starts with commissioning credentials, synthetic evidence and a known authorized scope. It does not run the systemd services or reproduce a real host boot.

The [stock demand reader](../internal/laneprovision/demand_garm_linux.go) follows the source job and its approved workflow definition. The active plan selects an eligible route. The [writer reservation](../internal/tier1writer/guarded_dir_lane_reserve_linux.go) binds repository, workflow, job, host, pool, request and epoch before allocation. The [provisioner](../internal/laneprovision/lane_linux.go) persists each attempt, resumes the same original and verifies release before seal. The writer and both local journals reopen after A1 staging and promotion, before grant issuance. A loaded race build initially reached A2 with a stale planning snapshot. The fixture now begins a fresh reconciliation barrier after each verified seal and collects a new bounded host inventory before the next demand. The one-minute planner limit remains unchanged. The installed observer must continue supplying fresh snapshots.

The [disposable host adapter](../internal/tier1writer/unattended_fixture_linux_test.go) uses local TLS, the real SQLite ledger and stock provider request paths. It synthesizes the owner, GARM, GitHub and storage responses. Each original CREATE loses its acknowledgement. Recovery requires exactly one fixture start. The fixture matches runner name and ID to the original job and attempt, samples the allocation, replays the same completion, withholds the storage receipt, then supplies matched retirement evidence and replays the release. No guest or real workflow runs.

### When a successor remains held

The prospective mode in #982 authorizes only the first epoch and its verified promotion. Continuing with that scope alone cannot authorize epoch two. The writer operator and host custodian must independently verify the full host admission requirements before relying on replenishment. Approval and installed evidence remain separate.

Earlier binaries exhausted the eight-attempt fixture after generic refusals. The candidate returns `successor_admission_required` only for a pinned prospective peer after promotion, a new operation and an absent matching reservation. The provisioner refunds only the refused call. Earlier uncertain work remains pinned and charged. An old exhausted journal still requires independent reconciliation. Never clear the journal or substitute another runner.

The allocator must also match the reservation during grant planning. In the competing regression an older A2 and B1 are visible together. Excluding the ineligible A2 only during lane selection let B1 attach, but the legacy grant cycle ranked A2 again and the writer refused it. The [grant cycle](../internal/brokerinput/active_writer_cycle_linux.go) now consumes the [writer's attached-job projection](../internal/tier1writer/server_linux.go) for birth pools, including a zero for an unattached pool. This preserves ordinary stock routes and leaves concurrent operation disabled on a single-lane installation.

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
go test ./internal/tier1writer -run '^TestTurnover(AfterSeparateApproval|WithoutChangingAdmission|InterruptedDemand|MixedHostLoss|HundredArrivals)$' -v
go test ./internal/laneprovision -run '^Test(RetryDiagnosticSurvivesRestartWithoutReset|LaneRetryBudgetExhaustsAndSurfaces)$'
```

The candidate already includes both CJ changes through published main. Do not reapply them.

## Three competing jobs across a restart · #948 local evidence only

Run `go test ./internal/tier1writer -run '^TestThreeWaitingJobsRestartBeforeGrantDispatch$' -v` on either candidate. After A1 releases, A2 is older than B1 and lacks standing approval. B1 reserves. A late delivery adds an even older competing attempt on B's own pool. All three are visible in the stock adapter. Stop the broker immediately before grant dispatch and reopen the writer and journals. Check the exact reservation key, host and job, and compare grant identities to the pre-dispatch set. A consumed historical grant is legitimate. Replan from the writer, start B1 once, withhold the storage receipt, release with evidence and restart before seal. Check B1's sealed allocation digest even when B2 advances the journal to the next epoch on the same poll.

The restart regression now expires the observation with B1 attached. It uses the installed capsule layout, signed continuity checks, pinned inventory challenge protocol and the writer's startup loop. The first automatic collection loses a host. The next complete pass must restore readiness with the same journal attempts. A missing or changed attached generation blocks reconciliation. After grant issuance the lane is consumed but stock CREATE has yet to establish the guarded charge. Only the exact empty capsule with its immutable unused grant link explains this interval. Reconciliation cannot renew or spend that grant. The regression restarts again after issuance, during execution, with withdrawal pending and after release before journal seal.

`TestCapsuleStandingTurnover` follows A1, B1 and A2 under one standing configuration, a shared cap of one and an overlapping B subgroup. Refreshes at each boundary use the production writer and disposable TLS endpoints. Run both with `go test ./internal/tier1writer -run '^Test(ThreeWaitingJobsRestartBeforeGrantDispatch|CapsuleStandingTurnover)$' -v`. Physical host process and storage census, upstream stock responses, execution and intake closure are simulated. The real host collector and installed turnover remain #948 evidence.

`TestInterruptedPlanningReadDoesNotExhaustOriginal` covers a failed planning read before reserve and attach. Only a failure known to precede submission returns that attempt. A prior uncertain write remains pinned. A missing reply after submission still consumes its bounded attempt. An operator must reconcile previously exhausted journals.
