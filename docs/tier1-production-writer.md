# Tier 1 Production Writer Service

This document describes the separately operated Tier 1 production writer
architecture, canonical v33 active ledger ownership, migration and rollback
rules, operator controls, and expected refusals for fixed preconfigured GARM
pools sharing one group cap on pinned Incus 6.0.4 + ZFS and stock GARM 0.2.2.

> **Status boundary:** Code-level fixtures exercise the real active v33 schema,
> migration/activation records, `capacity-tier1-writer`, stateless active
> `capacity-gateway`, and owner-claim mTLS RPC against active production-shaped
> ledgers. All live paths remain **default-off**. Isolated-host qualification on
> dedicated Incus/ZFS/GARM hosts is separate and not claimed by fixture runs.

## 1. Service Roles and Trust Boundaries

All inter-service communication uses **TLS 1.3 mTLS** with **distinct, pinned
leaf certificates per role**. Roles are derived strictly from the verified peer
certificate fingerprint against the immutable `tier1_active_activations` record
— never from request JSON.

| Service / Binary | Role Leaf | Ledger Access | Responsibility |
| --- | --- | --- | --- |
| `cmd/capacity-tier1-writer` (`serve`) | Writer Server Leaf (`writer_authority_id`) | **Sole writable handle** to canonical active v33 SQLite ledger on its own persistent storage | Owns the single `BEGIN IMMEDIATE` serialization boundary for writer generation/epoch, grants, pre-CREATE intents, owner operation claims, physical bindings, and one-time active releases. Coordinates guarded native owners and managed GARM metadata over mTLS. |
| `cmd/capacity-gateway` (`--allow-experimental-active-tier1-writer`) | `gateway` leaf + `allocator` leaf | **None** (refuses any local `database` / `identity_file` in active mode) | Stateless mTLS RPC bridge (`tier1writer.GatewayStockBridge`) behind `/v1/stock/native-original/{create,get,list,delete}` plus fixed-pool allocator loop (`brokerinput.ActiveService`) against managed GARM demand. |
| `cmd/capacity-native-domain` | `owner` leaf (per enrolled host) | **None** | Host-domain owner authenticating every execution/create/bootstrap/start/retire-stop/retire-delete claim directly against `capacity-tier1-writer`'s `/v1/native/claims*` endpoints. |
| `cmd/capacity-tier1-writer` (operator CLI) | `operator` leaf | **None** (via mTLS RPC only) | Read-only status inspection (`status`), grant pause/resume (`pause`, `resume`), authority fence (`fence`), and generation handover (`prepare-handover`, `commit-handover`). |
| `cmd/capacity-ledger` | Offline admin tool (stopped ledger only) | Direct maintenance when writer is stopped | Explicit transactional migration (`migrate-tier1-active`) and activation (`activate-tier1-active`). |

### Storage and Restore Domain Isolation

- The canonical active v33 SQLite ledger and its lineage identity file reside on
  persistent storage owned exclusively by `capacity-tier1-writer`, **outside**
  both the gateway and Incus host restore domains.
- There is **no two-way replication** and **no dual write** between
  `capacity-gateway` and `capacity-tier1-writer`.
- Ordinary `admission.OpenRuntimeSQLite` / `admission.OpenSQLite` enforce
  `user_version = 32` and physically refuse `user_version = 33`, preventing an
  ordinary gateway process from opening the canonical active ledger.
- WAL backups must use SQLite's consistent backup/snapshot facilities or a
  cleanly closed and checkpointed database. Never copy the main `.db` file
  alone.

## 2. Explicit Schema Migration (v32 -> v33) and Activation

1. **Migrate (`capacity-ledger migrate-tier1-active`):**
   - Calls `admission.MigrateActiveTier1SQLite` inside one `BEGIN IMMEDIATE`
     transaction.
   - Refuses offline (`runtime_kind != 'active'`), archive, restored, partial,
     or identity-mismatched ledgers without changing any persisted state.
   - Snapshots and verifies row-level SHA-256 digests across all 31 preserved
     v32 tables (balances, policies, profiles, reservations, charges,
     tombstones, unresolved operations) plus `PRAGMA foreign_key_check`.
   - Adds the active-only v33 tables (`tier1_active_activations`,
     `tier1_active_releases`, `tier1_writer_authority`,
     `tier1_writer_handovers`, `tier1_writer_operations`) with immutability and
     monotonicity triggers.
   - Leaves the ledger **unactivated** until step 2 completes.
2. **Activate (`capacity-ledger activate-tier1-active`):**
   - Calls `admission.ActivateTier1ActiveLedger` with an explicit
     `Tier1ActivationSpec` (`tier1-active-activation/v1`) binding:
     - exact `lineage_id` (immutable `runtime_kind='active'`),
     - exact `writer_authority_id` (writer server leaf SHA-256),
     - exact `controller_id`,
     - distinct `gateway_client_leaf`, `allocator_client_leaf`, and
       `operator_client_leaf`,
     - exact enrolled host `owners` cross-checked against `native_domain_bindings`,
     - exact fixed-pool `scopes` cross-checked against `broker_pool_profiles`,
       `broker_policy`, and `broker_group_policy`,
     - exact installed `qualification_id`.
   - Missing or mismatched inputs remain blocked; offline ledgers can never be
     promoted.

## 3. Startup Wiring (Default-Off)

- **Writer service:**
  ```bash
  capacity-tier1-writer serve --config /private/writer.json --allow-experimental-tier1-writer
  ```
  Refuses to start without `--allow-experimental-tier1-writer`, refuses
  wildcard/public listen addresses, refuses unmigrated/unactivated/fenced or
  wrong-authority ledgers, and requires `garm.managed_proxy = true` (no raw
  GARM token file).

  Each host requires `expected_owner_epoch` and `expected_owner_scope` and an
  enrolled ZFS policy for its guarded pool. Install the capacity-native-domain
  owner with its root-owned `retirement_enrollment` file and enroll a separate
  read-only custodian role under `retirement_readers` for each activated host.
  The writer and gateway require fresh proof of this exact custody before
  serving. Fresh grants also require current custody for the selected host.
  The dedicated capsule owner requires explicit
  [confined startup and independent enrollment](capsule-owner-service.md).
  Leave the owner, writer and gateway opt-ins off until operator qualification
  and rollout approval.
  See the [retirement custodian configuration](../cmd/capacity-retirement-custodian/README.md).
- **Gateway service (active Tier 1 writer mode):**
  ```bash
  capacity-gateway --config /private/gateway-active.json --allow-experimental-active-tier1-writer
  ```
  - Default-off (`EnableActiveTier1Writer = false`).
  - Refuses `active_tier1_writer` configuration without the explicit CLI flag.
  - Requires `expected_lineage_id`, `expected_qualification_id` and
    `expected_generation` in the gateway's `active_tier1_writer` configuration.
    Gateway and allocator writes stay pinned to that generation. Re-enroll the
    gateway configuration after an authorized writer handover.
  - A refused original-handle DELETE returns HTTP 503. Its authenticated
    `blocked_reason` and `operator_action` reach the provider's stderr. The
    provider returns failure while the charge is held. An unknown STOP or
    DELETE calls for original-operation readback. After verified DELETE, check
    the original process/cgroup and ZFS disappearance.
  - Refuses local `database` or `identity_file`, `native_stock`,
    `--allow-experimental-guarded-native-stock`, `--allow-experimental-stock-provider`,
    `--allow-experimental-provisioning`, or reused role leaf certificates.
  - Queries writer `GET /v1/tier1/status` synchronously before serving and
    **fails closed** if the writer is unreachable, unactivated, fenced,
    handover-pending, controller-mismatched, or qualification-mismatched.
  - Mounts `/v1/stock/native-original/{create,get,list,delete}` strictly on
    `tier1writer.GatewayStockBridge` with zero offline fallback, and runs
    `brokerinput.ActiveService` against the same writer authority. If the
    pinned writer recognizes an exact repeated CREATE, the gateway calls
    the original recovery route and reports success only after a fresh
    read confirms the same opaque handle is running. A changed command or
    a missing original stays held.
- **Prior read-only and ordinary stock gateway modes** remain completely
  preserved when `--allow-experimental-active-tier1-writer` is not selected.

## 4. Operator Visibility and Controls

All operator controls authenticate with the pinned `operator` leaf via
`cmd/capacity-tier1-writer`:

- `status --config /private/operator.json` — reports `state` (`inactive`,
  `active`, `grants_paused`, `pending_outcome`, `fenced`, `handover_pending`),
  `generation`, `authority_id`, `lineage_id`, `controller_id`,
  `qualification_id`, `audit_sequence`, `pending_operation_count`,
  `unresolved_create_count`, `unresolved_dispatch_count`,
  `unresolved_retirement_count`, `held_charge_count`, `active_grant_count`,
  `group_charged`, `pending_handover`, and `retirement_custody_ready`.
  A false custody value means the installed authority is unavailable even
  when the ledger reports an active generation.
- `pause --config /private/operator.json` — atomically sets `grants_paused=1`
  so new grant issuance stops (`ErrGrantsPaused`, allocator reports
  `state="paused"`) **without stopping or disrupting existing running jobs**.
- `resume --config /private/operator.json` — atomically clears `grants_paused=0`.
- `fence --config /private/operator.json --reason "..."` — permanently fences
  the writer authority while preserving all held charges.
- `prepare-handover` / `commit-handover` — single-hold monotonic generation
  rotation (`from_generation -> from_generation + 1`) that permanently fences
  the prior writer authority and stale clients.

## 5. Rollback, Recovery, and Expected Refusals

For expiry warnings and the one-time generation change for a never-used
prospective DIR pair, see [dormant role renewal](dormant-dir-renewal.md).
Keep the original activation and birth receipts. A separately approved
renewal derives the effective pins before promotions and scope expansion.

- **Never promote an old backup automatically:** If the writer loses durable
  state or cannot prove lineage/generation continuity, it **holds** and fails
  closed. A restored backup with an older generation cannot mint a valid new
  epoch or serve clients pinned to a newer generation.
- **No elapsed-time handover:** `PrepareActiveTier1Handover` and
  `CommitActiveTier1Handover` refuse with `ErrTier1UnresolvedHandover` while
  any pending operation, unresolved CREATE intent, in-flight dispatch, or
  unresolved retirement exists.
- **Idempotency and altered-replay refusal:** Every mutation carries a 64-hex
  `operation_id` and canonical request digest verified inside the same
  `BEGIN IMMEDIATE` transaction. Same `operation_id` + same digest returns the
  original receipt (`replayed: true`); same `operation_id` + altered payload
  refuses with `ErrConflict` (`operation_conflict`).
- **Unknown operations and reconnect recovery:** Lost CREATE/START/STOP/DELETE
  replies keep the original charge held (`state="pending_outcome"`). Gateway
  restart reconnects to the same writer authority and reconciles by read-only
  observation without blindly retrying CREATE, STOP, or DELETE.
- **Independent owner attempt custody:** The enrolled owner spends the exact
  write opportunity before physical CREATE, bootstrap, START, STOP, and
  DELETE. A lost spend response leaves the operation held. For DELETE the
  writer must also read back the exact independently anchored acceptance
  before requesting fresh physical retirement proof. If custody, original
  acceptance, or storage evidence is unavailable, preserve the charge and
  use authenticated readback of that operation. Escalate a missing or stale
  pin for isolated requalification. Leave the existing journals in place.
- **Physical identity and exact one-time release:** Same-name replacements are
  refused (`NativeStockBlockedReplacement`) without stopping or deleting the
  replacement. Busy jobs (`NativeStockBlockedBusyJob`) and undrained runners
  (`NativeStockBlockedUndrained`) retain their charges. Capacity is released
  **exactly once** (`releases` + `tier1_active_releases`) only after
  authoritative Incus/ZFS physical disappearance proof — never on DELETE HTTP
  200, 404, TTL, empty list, or controller restart alone.
- **Read-only shared-cap denial evidence:** When a queued job is denied on the
  shared group cap, denial observation (`POST /v1/tier1/grants/observe-denial`)
  runs in a physically read-only transaction (`BEGIN DEFERRED`, zero writes,
  exact binding to the occupying reservation's `request_key`).
