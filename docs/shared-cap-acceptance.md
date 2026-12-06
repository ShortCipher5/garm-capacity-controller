# Disposable acceptance: two repos, one shared slot, proven reuse

**Live host runtime writes remain deliberately gated off by default.** This
document specifies the Tier 1 code entry points and the evidence procedure for
a separately approved isolated installation; it is not permission to enable
production flags, mutate pool settings, or run against shared/live hosts.

## Code Blocker vs. Separate Future Isolated-Host Proof

1. **Stock Incus `v6.0.4` `CREATE` receipt limitation (code/upstream boundary):**
   Pinned stock Incus `v6.0.4` `POST /1.0/instances` returns an operation
   carrying only name-keyed `/1.0/instances/<name>` URLs, not an authenticated
   physical UUID or kernel-handle receipt (`volatile.uuid` is mutable user
   config and is never accepted as authority). Consequently, race-free first-read
   binding cannot be claimed against an unowned multi-writer stock Incus socket.
   Instead, the owned `capacity-native-domain` execution server
   (`internal/nativecontrol.NewGuardedExecutionServer`) enforces single-writer
   custody over its private capsule Incus admin Unix socket (`SO_PEERCRED` +
   `statx` mount/inode continuity + locked network namespace with zero
   non-loopback links/sockets + `surfaceMu` serialization + pre-`CREATE`
   `ObserveAbsent` + stopped `(UUID, Generation, DatasetGUID)` pin + running
   `(PIDNamespaceInode, CgroupInode)` kernel-fd pin). See
   [original-incarnation-fence.md](original-incarnation-fence.md).
2. **Deliberate runtime gate (disabled by default):**
   Active runtime-lineage ledgers (`RuntimeLineageBound() == true` in
   `cmd/capacity-gateway/native_stock.go`, `internal/admission`, and
   `internal/nativecontroller`) and capsule host activation remain gated off by
   default so no installation silently becomes a live writer without separate
   isolated-host qualification.
3. **Storage backend qualification:**
   Authenticated physical retirement proof (`internal/nativeretained.ObservePhysicalProof`
   and `internal/admission.ReleaseGuardedOriginalStockRunner`) explicitly
   qualifies `"zfs"` only (`Dataset` + pool-wide `DatasetGUID` absence with
   `PoolFreeingBytes == 0`). Non-ZFS backends fail closed with
   `ErrUnqualifiedStorageBackend`.
4. **Separate future isolated-host proof:**
   Verifying the real Linux capsule, ZFS pool, and unmodified stock GARM `v0.2.2`
   against two dedicated private GitHub repositories on an isolated host is a
   separate post-review qualification step, distinct from the code-level stack
   wired here.

## Declare and qualify the scope first

- Independently review the exact controller, provider (`cmd/capacity-provider`
  with `"create_origin": "stock-native-original-v1"`), `cmd/capacity-native-domain`
  (`NewGuardedExecutionServer`), unmodified stock GARM `v0.2.2`, Incus `v6.0.4`,
  and runner artifacts; immutable source/build identities; repository IDs and
  fixture workflow commits; and the enrolled host and resource profiles.
- Verify the installed Mumbai-equivalent Debian build and record exact Incus,
  Linux, ZFS and package provenance for the disposable host. Component checks
  on Incus 7.0.2 do not qualify the full installed writer. Prefer a dedicated
  underlying zpool. The physical proof observes pool-wide freeing, including
  async destroys from other Incus storage pools on that same zpool.
- Review the independently maintained owner attempt journal, its paired
  monotonic checkpoint and both enrollment roles. Keep their recovery and
  backup lifecycles outside any gateway or writer database restore. Exercise
  loss of the checkpoint on the isolated build. Confirm the custody hold
  causes rejection of a fresh grant and physical dispatch.
- Use two dedicated private fixture repositories, A and B, with **preconfigured
  fixed isolated stock GARM pools** and distinct reviewed labels (for example,
  `["self-hosted","linux","x64","repo-a-isolated"]` and
  `["self-hosted","linux","x64","repo-b-isolated"]`). Every required job label
  must match its exact intended pool and exclude unrelated runners. **Keep stock
  GARM pool settings and labels fixed** — Tier 1 never writes dynamic GARM pool
  settings or labels.
- In the ledger, pin one named `ServerGroup` covering both repository pools on
  the enrolled host, the policy revision, and `Limit.Runners = 1` while leaving
  CPU/RAM/disk/pool/repo budgets large enough to fit a second runner so only
  the 1-runner shared group cap binds.
- Preserve an independently reviewed declaration before A starts, including the
  scope digest, acceptance window (1–300 seconds after independently verified
  release), abort conditions, and sources for GitHub, ledger, and retirement
  evidence.

## Installed Entry Points (Do Not Execute Without Authorization)

### 1. Offline Ledger Journal Preparation & Blocked-State Inspection

```bash
# Explicitly install the v2 stock handle journal + additive Tier 1 owner-epoch,
# pre-CREATE intent, and physical-binding tables on an offline qualification ledger
# (keeps PRAGMA user_version = 32; runtime-lineage ledgers are refused):
capacity-ledger prepare-tier1-journal --source /path/to/private/qualification.db

# Read-only operator inspection of bound owner epochs, shared-group runner charges,
# and per-runner active/blocked/released states:
capacity-ledger tier1-status --source /path/to/private/qualification.db
```

### 2. Provider, Gateway, Owner, and Shared-Cap Cycle Wiring

- **Provider plugin (`cmd/capacity-provider`):** Configure
  `"create_origin": "stock-native-original-v1"` with dedicated per-pool `stock_tls`
  mTLS 1.3 client certificates. `CreateInstance` publishes the committed opaque
  `stockhandle.Handle` as `ProviderID`; `GetInstance` and `DeleteInstance`
  refuse empty or runner-name-fallback `GARM_INSTANCE_ID` values locally before
  loading TLS or contacting the gateway (protecting against stock GARM `v0.2.2`
  failed-`CREATE` cleanup name fallback).
- **Execution owner (`cmd/capacity-native-domain`):** Runs
  `nativecontrol.NewGuardedExecutionServer`, serving challenge-bound
  `/v1/native/owner-epoch`, `/v1/native/physical-identities/<start_claim>`,
  `/v1/native/executions/<permit>/recovery`,
  `/v1/native/executions/<permit>/current-incarnation`, and
  `/v1/native/retirement-operations/<delete_claim>/physical-proof`, enforcing
  `X-Garm-Native-Owner-Epoch` and `X-Garm-Native-Owner-Scope` on every request
  and permanently latching its fence on any boundary/socket/daemon drift.
- **Controller & RPC bridge (`cmd/capacity-gateway` `--allow-experimental-guarded-native-stock` -> `internal/gateway.NewGuardedNativeStock` + `internal/gatewayrpc.NewGuardedNativeStockHandler`):**
  Single explicit, default-off activation switch wiring `CREATE`, `Get`, `List`,
  and `Delete` through `NewGuardedNativeStock` (`RequireOwnerEpoch` forced on
  every enrolled host, with zero fallback to unguarded `NewNativeStock`),
  composing `Coordinator.ExecuteGuardedOriginal`, `RecoverStockProviderCreate`
  (zero-`POST` reconnect recovery), `StockDeleteCurrentRead` behind
  `admission.CheckStockDeleteHandle`, `RetireFenced` (real job drain + fenced
  `STOP`/`DELETE`), and `ReleaseGuardedRetired` (ZFS physical proof -> one-time
  `BEGIN IMMEDIATE` release). This offline model entry point refuses active
  `RuntimeLineageBound()` ledgers.
- **Installed active writer:** For the isolated candidate use
  `capacity-gateway --allow-experimental-active-tier1-writer` with
  `capacity-tier1-writer serve --allow-experimental-tier1-writer`. Use the
  separate mTLS roles and v33 ledger in the
  [active writer guide](tier1-production-writer.md). The independently
  authenticated owner must spend the exact write opportunity before each
  operation. Release also requires anchored original DELETE acceptance and
  fresh physical proof.
  The native-domain command still refuses capsule activation. Complete the
  [installed confinement source](original-incarnation-fence.md) before
  qualifying the exact disposable build. Both active writer flags are off by
  default. Keep the offline guarded-native and generic provisioning flags off
  in the active writer configuration.
- **Shared-cap allocator evidence (`internal/brokerinput.GrantCycleWithSharedCapEvidence`):**
  Observes fixed-label pools via `garmapi.DemandClient` without mutating GARM
  pools, runs the single grant-issuance decision in `GrantCycle`, and on zero
  issued grants collects `SharedCapDenialEvidence` via strictly read-only
  `store.ObserveSharedGroupCapDenialReadOnly` (`mode=ro&_query_only=true`,
  labeled `read_only_later_observation`) binding Repo B's queued job, `GroupID`,
  `PolicyRevision`, `AuditSequence`, and Repo A's occupying charged reservation
  `RequestKey` without issuing any grant even if A's slot frees in between.
- **Automated protocol regression fixture (for CI / authorized test runs):**
  `go test -race ./integration/offlinestack -run TestTier1InstalledTwoRepoSharedCapOneTurnoverWithRecoveryAndFences`

## Operator-Facing Blocked States

| Reported State / Reason | Meaning & Charge Disposition |
| --- | --- |
| `blocked_missing_or_name_fallback_handle` | `GARM_INSTANCE_ID` is empty or a runner-name fallback rather than an opaque `stockhandle.Handle`; refused before mutation, charges retained. |
| `blocked_owner_epoch_unavailable_or_replaced` / `Tier1StateBlockedOwnerFence` | Guarded owner is unreachable, fenced, replaced, or restored (`OwnerIncarnation` mismatch); mutation denied, charges retained. |
| `Tier1StateBlockedCreateUnresolved` | Interrupted `CREATE` could not be reconciled to a verified running runner on the original owner incarnation; second `CREATE` forbidden, charge retained. |
| `blocked_runner_job_in_progress` / `Tier1StateBlockedBusyJob` | Bound numeric GitHub runner has an `in_progress` job; `STOP`/`DELETE` refused, charge retained. |
| `blocked_runner_not_drained` / `Tier1StateBlockedUndrainedRunner` | Idle or unsealed runner lacks terminal job completion + guest `process_tree_exited_unqualified` & `guest_network_closed` root fence; retirement refused because idle stock runners can still accept jobs. |
| `blocked_same_name_replacement_or_identity_drift` | Live host `(ResourceID, Generation, DatasetGUID, PIDNamespaceInode, CgroupInode)` does not match original physical binding; replacement is never stopped or deleted, original charge retained. |
| `blocked_unqualified_storage_backend` / `Tier1StateBlockedUnqualifiedBackend` | Storage backend is not `"zfs"`; release refused, charge retained. |
| `blocked_retirement_outcome_unknown` | No verified successful original DELETE. Reconcile the original STOP or DELETE from authenticated owner and custody records. |
| `blocked_original_retirement_custody` | The exact independent owner arming or DELETE acceptance could not be verified. Check the retained pins and original records before reading back again. |
| `blocked_awaiting_zfs_physical_retirement_proof` / `Tier1StateBlockedAwaitingPhysProof` | Original DELETE succeeded. Keep the charge until the original cgroup and PID namespace are gone, the owner verifies direct instance absence, and the exact dataset/GUID has been reclaimed with `PoolFreeingBytes == 0`. |
| `released_once` (`Tier1StateReleasedOnce`) | One-time ZFS physical retirement proof verified and committed; subsequent `DeleteInstance` retries return `already_released` (`NotFound` exit `30`) without releasing a second slot. |

## Acceptance sequence (after prerequisites are qualified)

1. **A occupies the slot.** Bind A's authenticated GARM job ingestion and
   GitHub run/attempt/job to the numeric registration, grant batch, charged
   reservation, `GuardedStockCreateIntent`, opaque `stockhandle.Handle`,
   `StockIdentityReceipt`, and `GuardedStockPhysicalBinding` (`ResourceID`,
   `Generation`, `Dataset`, `DatasetGUID`, `PIDNamespaceInode`, `CgroupInode`,
   `OwnerIncarnation`). Observe A running before testing contention.
2. **B is denied by the named group while A holds the slot.** Capture B's
   queued unassigned GitHub run/attempt/job and run
   `GrantCycleWithSharedCapEvidence` passing A's `RequestKey`. Confirm
   `SharedCapDenialEvidence` binds B's queued job, `GroupID`, `PolicyRevision`,
   `GroupRunnerLimit == 1`, `ChargedGroupRunners == 1`, and
   `OccupyingRunner.RequestKey == A.RequestKey`, with zero B grants,
   reservations, or dispatches created.
3. **A and its storage are independently proven retired.** A completes
   naturally and guest init records `process_tree_exited_unqualified` with
   `guest_network_closed == true`. Execute `DeleteInstance` with A's opaque
   `stockhandle.Handle`: verify `StockDeleteCurrentRead` passes, `STOP` and
   `DELETE` complete once under A's `OwnerIncarnation`, `ObservePhysicalProof`
   verifies held cgroup removal + held PID-namespace termination + direct `404`
   instance absence + ZFS dataset/GUID absence (`PoolFreeingBytes == 0`), and
   `ReleaseGuardedOriginalStockRunner` releases A's single slot once (`1 -> 0`).
4. **The same B job starts and succeeds.** Run `GrantCycleWithSharedCapEvidence`
   after A's verified release, issue B's single grant (`0 -> 1`), create B on a
   distinct numeric runner registration and distinct physical incarnation, and
   verify both final jobs succeed while group charge checkpoints read `(1, 0, 1)`
   and never exceed `1`.

## Reuse the existing offline comparator

Use the [`two-repository-turnover-v1` input and command](../deploy/runtime/trusted-job-recovery/README.md#offline-comparison-did-both-competing-repositories-actually-finish)
in `deploy/runtime/trusted-job-recovery/check_turnover.py`. Capture B's
unassigned attempt while A is active and real final attempt snapshots for both
jobs, retaining the pre-run policy, A's registration-to-reservation binding,
`SharedCapDenialEvidence`, and the `capacity-retirement-observation-v1` receipt.

## Stop conditions

Stop and preserve outstanding charges if a second grant can escape the cap,
any authority, owner epoch, chronology, original runner/kernel/storage identity
or receipt is missing or contradictory, or the exact charge cannot be
reconciled. Keep fixture, installed, and production claims separate.

For rollback, pause new grants with the active writer's operator role. Retain
existing runner charges, allow busy jobs to finish, and preserve the original
ledger and custody records. Keep authenticated readback available for
ambiguous operations. Idle or undrained runners may still accept jobs after
grants have paused. Check the exact original drain and hold states. Withdraw
the experimental gateway and writer flags
after the isolation and held-charge status have been checked. Re-enroll only
after reviewing the unchanged exact lineage and completing a fresh bounded
reconciliation. Record the tested build, scope, scenario IDs and disposition
of each held allocation.

Operator qualification follows source review. Obtain authorized access to the
disposable ZFS candidate, verify the exact build and dependency provenance,
and record the confinement evidence, independent custody and the full
two-repository rehearsal. Keep the issue open for hosted sign-off and the
separate rollout decision.

## Tier 1 production writer service

For the separately operated active v33 Tier 1 writer service
(`cmd/capacity-tier1-writer`), canonical ledger ownership, v32 -> v33 migration
and activation, stateless active gateway startup, operator pause/handover
controls, and expected refusals, see
[tier1-production-writer.md](tier1-production-writer.md).
