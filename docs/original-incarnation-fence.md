# Original-incarnation fence: installed ownership boundary and race-free first read

Status: installed Tier 1 guarded architecture and stock Incus 6.0.4 blocker analysis. Write/scaling flags and runtime-lineage activation remain disabled by default.

## 1. Installed ownership boundary trace

The installed Tier 1 path spans five explicit trust and custody boundaries:

1. **External provider subprocess (`cmd/capacity-provider`, `create_origin: "stock-native-original-v1"`):**
   - Holds only the per-pool `stock_tls` client certificate, never Incus credentials, GARM admin tokens, or SQLite paths.
   - Routes `CreateInstance`, `GetInstance`, `ListInstances`, and `DeleteInstance` exclusively to `/v1/stock/native-original/{create,get,list,delete}`.
   - Parses `GARM_INSTANCE_ID` with `stockhandle.Parse` **before** loading TLS or dialing the gateway. When stock GARM v0.2.2 falls back to passing a runner name on failed-`CREATE` cleanup, `capacity-provider` refuses the name as authority (`exit 1`) and never invokes generic `/v1/delete`.
2. **Gateway RPC & Stock Bridge (`internal/gatewayrpc.StockHandler` → `internal/gateway.NativeStock`):**
   - Verifies TLS 1.3 peer leaf against the exact one-leaf-per-pool `StockScope` allowlist, separate from all prepared, source, admin, and owner claim roles.
   - Redeems a pre-committed `BrokerGrant` into a reservation and `ExecutionPlan` inside a single `BEGIN IMMEDIATE` SQLite transaction before any owner mutation.
3. **Coordinator & Durable Owner-Epoch Fence (`internal/nativecontroller.Coordinator` ↔ `internal/admission.SQLiteStore`):**
   - Before any `CREATE`, `START`, or retirement step, binds or verifies the live owner's CSPRNG process commitment (`OwnerIncarnation` + `OwnerScopeSHA256`) in `guarded_native_owner_epochs` (and optional external `writeranchor` checkpoint custodian).
   - Sends `X-Garm-Native-Owner-Epoch` and `X-Garm-Native-Owner-Scope` on every HTTP operation and requires matching authenticated headers on every reply.
   - On **controller restart**, a reconnected controller resumes against the **same still-authoritative owner** only when the live owner answers a fresh 32-byte CSPRNG challenge on `/v1/native/owner-epoch` with the exact persisted `OwnerIncarnation`, `OwnerScopeSHA256`, and `NativeServerKey`. A restarted, replaced, or restored backup owner cannot reproduce the in-memory CSPRNG `OwnerIncarnation` (nor advance past a held/mismatched `writeranchor` epoch) and is denied while reservations stay charged.
4. **Guarded Execution Owner (`cmd/capacity-native-domain` → `internal/nativecontrol.NewGuardedExecutionServer`):**
   - Claims the single `nativeapi.Client` (`ClaimOwner` / `ClaimClient`), verifies four distinct role keys (`serverLeaf`, `claimLeaf`, `controllerClientLeaf`, `controllerServerLeaf`) with distinct local SPKIs, verifies `CheckReportedPrivateAdminV2` (`/1.0` over Unix root with `addresses == []` and no HTTPS/debug/metrics/cluster listeners), and mints its one-time CSPRNG `ownerEpoch` in memory.
   - Serializes every managed Incus surface transition under `withManagedSurface` (`surfaceMu` + pre/post boundary and daemon identity checks).
   - Permanently latches `fenced = true` if the cgroup/namespace/storage boundary, Unix socket inode (`topologyLost`), `SO_PEERCRED` `(uid, gid, pid)`, `/proc/<pid>/starttime`, `pidfd` liveness, or private listener config ever becomes unavailable or drifts. Exclusivity is never claimed from a socket inode, endpoint config, role certificate, Go mutex, or route allowlist alone.
5. **Private Incus 6.0.4 Daemon & Guest Kernel Objects (`internal/nativedomain` / `internal/nativecapsule`):**
   - Launched fresh once from a SHA256-verified root FD (`birth.json` `O_EXCL`) with no network listeners; guest PID1 pidfd, PID namespace FD (`PIDNamespaceInode`), cgroup2 directory FD (`CgroupInode`), and ZFS dataset GUID are held in kernel descriptors across `START`, drain, `STOP`, `DELETE`, and storage reclamation.

## 2. Exact design for a race-free first read (and the stock Incus 6.0.4 blocker)

### Why stock Incus 6.0.4 alone cannot prove `CREATE → physical UUID` to the ledger

Pinned stock Incus 6.0.4 answers `POST /1.0/instances` (`CreateStopped`) with HTTP `202 Accepted` and an operation resource containing **only** `/1.0/instances/<name>` (`parseOperation` in `internal/nativeapi/operation_linux.go`). Neither the `202` response nor the terminal `200` operation receipt carries `volatile.uuid`, `volatile.uuid.generation`, PID/cgroup, or the ZFS dataset GUID, and unmodified Incus 6.0.4 generates `volatile.uuid` internally rather than attesting a caller-chosen UUID in the operation receipt.

Consequently, if any second writer inside the host/root boundary could reach the private `incusd` Unix socket or backing ZFS dataset between `POST /1.0/instances` and the first `GET /1.0/instances/<name>`, it could replace `<name>` with a byte-identical spec whose new `volatile.uuid` would be mistaken for the original on the first read.

### Race-free first-read design

Within the guarded owner (`executionOwner`), the single-owner interval is fenced as tightly as unmodified Incus 6.0.4 permits:

1. **Serialized absence-to-create bracket:** Under `withManagedSurface`, the owner verifies live `ownerEpoch` + private listener `addresses == []`, confirms exact HTTP `404` on `/1.0/instances/<name>` (`ObserveAbsent`), and immediately submits `CreateStopped` with the exact compiled spec (including the unique per-attempt `user.user-data` bootstrap payload). Daemon name uniqueness guarantees `CreateStopped` succeeds only if `<name>` was absent at submit.
2. **Compiled-spec + ZFS GUID stopped bracket:** Terminal `CREATE` observation and `VerifyStoppedQuota` verify stopped state, full compiled config/device/base-image equality (including the per-attempt bootstrap payload), `volatile.uuid`, and root-read ZFS `Dataset` + `DatasetGUID` bracketed by identical stopped instance reads.
3. **Held kernel + running storage bracket:** `Start` re-verifies the stopped `ResourceID` + `DatasetGUID` under `withManagedSurface`; `ObserveGuestIncarnation` opens and holds kernel `pidfd`, `pidns` (`PIDNamespaceInode`), and `cgroup2` (`CgroupInode`) FDs while reading `volatile.uuid` and `volatile.uuid.generation` on **both** sides; `VerifyRunningStorage` re-verifies running `ResourceID`, `Generation`, live `VerifyRunning(pid)`, and ZFS `DatasetGUID` before minting the receipt.

### Precise missing capability and owned-component requirement

- Tier 1 uses stock Incus and the owned capsule. The missing source is the live confinement verifier. It needs an approved definition of the trusted host processes and a kernel-enforced boundary that prevents other processes from reaching the private administrative socket, entering the capsule namespaces or mutating the delegated ZFS dataset. The launch and recheck path must also verify the exact executable, helpers, loader and libraries used by the host launcher and sealed capsule.
- The Tier 1 integration owner and native-runtime maintainers must review the trusted process scope and the enforceable launcher and dependency contract. The next implementation step is to retain that live boundary at capsule birth, recheck it in `internal/nativeapi.CheckBoundary`, and only then connect `cmd/capacity-native-domain --capsule-config` to the custody-only composer. An image hash, private listener report or certificate pin supplies only its corresponding observation.
- Keep the public refusal and write flags off while the source boundary is incomplete. Verify the resulting build on the separately authorized isolated ZFS candidate using the [shared-cap acceptance sequence](shared-cap-acceptance.md).

## 3. Coordination with newer `main` commits and in-flight PRs

This branch is stacked on draft `#616` (`0703f2e0`, including `#623`). Newer patches on `main` and in-flight PRs are recorded here for clean rebase coordination rather than copied or replaced:

- **Shared-cap read-only planner/GitHub/ledger observation stack on `main`:** `#637` (`d7cc9e0d`), `#638` (`fc58709f`), `#639` (`70927057`), `#640` (`1c0245b4`), `#641` (`c72410e7`).
- **Capsule transport, listener, clock, and restore provenance guards on `main`:** `#635` (`ae8790aa`), `#636` (`0b311c88`), `#644` (`f902c861`), `#646` (`a8be06ed`), `#648` (`d24bef96`), `#651` (`cf4a3be2`, `98cdbf15`), `#652` (`13c1d928`), `#654` (`ed788a76`).
- **In-flight open PRs left untouched:** `#656` (remote disk TLS peer cutoff), `#657` (capsule admin state PUT body guard), `#658` (disabled-pool review restart test).
