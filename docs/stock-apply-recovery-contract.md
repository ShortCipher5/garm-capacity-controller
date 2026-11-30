# Stock settings apply: recovery contract and compatibility gap

**Code and offline acceptance only.** This document is the precise gap
analysis required by plan 02 in place of a stock write adapter. It defines
what any future compatible adapter must establish, shows why the pinned stock
GARM v0.2.1 interface cannot satisfy it, and points at the fail-closed
implementation that enforces the boundary today. It authorizes no live server
change, new access grant, or unattended write.

## What exists now

`internal/brokerinput/stock_apply_state_linux.go` implements a durable,
inactive-by-default controller state per reviewed scope:

- Operator-facing states: `unavailable` (the default), `proposed`,
  `paused_maintenance`, `applied_when_proven`, and `outcome_unknown`.
- The operator view reports why each command is disabled and what is still
  charged. Mutating Garm commands (`apply`, `resolve_outcome`, `rollback`)
  are never enabled on this path; a matching old or new settings readback is
  recorded as an observation only and can never complete, apply, or release
  an operation.
- Pause and resume are controller-local maintenance controls. Pause blocks
  new work and persists across restart; resume never resolves, clears, or
  reclassifies a pending or unknown operation.
- Restrictive state lives in an owner-private SQLite journal (lineage-pinned,
  instance-bound, single-writer, one BEGIN IMMEDIATE transaction per mutation
  plus audit). Restart presents an in-flight write as `outcome_unknown` and
  holds all charges.
- The only exit from `outcome_unknown` is `RecordProvenOutcome` with a
  supported capability claim and a complete proof bound to the exact
  operation. No stock path can produce either today, so the exit is
  unreachable in production.

`internal/brokerinput/stock_apply_capability_linux.go` defines the
capability inputs and the adapter contract assessment. The qualified
interface registry is empty on purpose: every production claim fails closed.

## What the authenticated dashboard shows

The repository policy area renders stock settings apply and its operation
status read-only. When the gateway is configured with the owner-private
stock-apply journal (`stock_apply` journal/lineage/identity/scope), the
dashboard shows the authenticated `/admin/api/v1/stock-apply` snapshot —
real paused/unresolved/proposed state with every command disabled — and the
advisory loop consumes the same durable pause/unresolved verdict as a veto
on new stock maximum proposals. Without that configuration the panel keeps
its explicit unavailable rendering instead of deriving charge, pause, or
readiness from another dashboard endpoint; it never opens a journal itself.
A missing operation charge is explicitly unknown, not zero; if an offline
view has a recorded charge, it labels that value as last recorded, not
current capacity. The dashboard offers no write controls.

### Restart during a local recovery transaction

The gateway and `capacity-stock-recovery inspect` open an existing WAL journal
as SQLite readers even on first start. They can inspect the last committed
state while a recovery process holds the writer lock. Each snapshot verifies
the private file, journal lineage and controller binding. An outstanding
dispatch remains unresolved and charged. A healthy observer, a local resume,
or an unchanged settings readback does not qualify a writer or authorize a
second dispatch. Only the local pause/resume commands need the writer opener.

### Reading a scoped recovery view

The bound controller's read-only `View` takes the reviewed scope and its
settings evaluation. The optional `readback` contains the measured maximum
and the caller's freshness assessment for that capture. A missing capture
omits the field. Earlier projections without the field remain readable.
The proposed old and desired maxima remain labeled as proposal history.

| Operator field | Evidence and interpretation |
| --- | --- |
| Local admission pause | The mode row for the reviewed scope records whether admission is paused. Lifting the pause keeps the existing operation and charge. |
| Managed listener drain | The stock-apply journal has no witness for listener drain. Only the protected Service owner observes successful suspension after the listener closes, entered handlers finish and the old session is revoked. Existing idle runners can still accept jobs. |
| Exact upstream operation outcome | A dispatched or uncertain operation remains unresolved under either pause state. An unsubmitted proposal has no recorded submission. A historical proven outcome applies only to its specific operation. |
| Observed pool settings | The read-only capture can report a fresh or stale value, including a match with the old or desired maximum. The operation still needs its own authoritative result. |

After a lost pause acknowledgment, inspect with `RecoverScope` before
deciding whether to request a stop again. Reissuing the request after a
resume starts a new local pause. A pending upstream operation continues to
block new admission, apply and rollback. For stock v0.2.1, exact completion
after interruption, continued exclusion of late writers, and exclusive
ownership of the controlled fields remain unproved.

### Operating the existing private journal on Linux

The journal owner can inspect, pause, and lift the local admission pause
with `capacity-stock-recovery`. Supply the active journal, its independently
configured lineage and bound controller identity, and the digest of the
reviewed scope. The command opens an existing bound journal. It runs
locally and has no network endpoint or GARM settings client.

```sh
go build -o capacity-stock-recovery ./cmd/capacity-stock-recovery
./capacity-stock-recovery inspect --journal "$journal" --lineage "$lineage" --identity "$identity" --scope "$scope"
./capacity-stock-recovery pause --journal "$journal" --lineage "$lineage" --identity "$identity" --scope "$scope" --expect "$reviewed_revision" --reason 'maintenance'
```

Copy the returned `mode_revision` from the inspection into
`reviewed_revision` for the intended change. For a later lift, inspect again
and use `resume` with that revision and a new reason. A committed decision
changes the scope's revision even when timestamps repeat. The guarded
command refuses an old decision even if an intervening stop and resume
return the mode to its original value. Lost output calls for a fresh
inspection and operator review. Reading current mode does not establish
which caller committed it. The revision covers local mode decisions in this
active journal; it cannot detect restoration of an older same-lineage copy.

The JSON result reports the local pause and open work from one SQLite
transaction. An open operation carries its ID and last recorded runner
charge. An absent charge means the journal has no open operation to report.
`listener_drain` is `not_observed`. An accepted or uncertain operation
reports `upstream_outcome: unresolved`; the other cases report
`not_observed`. Lifting the local pause preserves the open operation,
including its charge. The stock adapter remains observe-only.

For a handoff about a particular open operation, take its local
`operation_id` from the original inspection and supply it on the next read.

```sh
./capacity-stock-recovery inspect --journal "$journal" --lineage "$lineage" --identity "$identity" --scope "$scope" --operation "$operation_id"
```

Inspection exits unsuccessfully with no summary if that operation has closed
or the scope now holds a different operation. A successful inspection describes
the journal at the transaction that read it. The local ID identifies the
journal record. GARM has no corresponding recoverable request ID.

A collector must take the operation ID before capturing settings and charge.
The recording transaction checks that the same ID is still current. A delayed
capture for a withdrawn proposal cannot change the replacement’s readback,
drift flag or charge. `inspect` reads the latest 256 local audit sequence
positions to find the open operation's last readback or its initial proposal.

| `last_recorded_readback` | Meaning |
| --- | --- |
| Omitted on inspection | No open operation, or inspection reached its initial proposal before finding a readback. |
| `status: operation_matched` | The recording transaction verified the supplied operation ID. The comparison reports a baseline match, a target match or a difference from both. |
| `status: legacy_scope_only` | An earlier writer recorded a readback under the current scope without checking the operation expected by the collector. Capture attribution is unknown. |
| `status: history_outside_inspection_window` | The recent sequence window contains neither the proposal nor a readback for the open operation. Earlier history is unexamined. |

The `recorded_at` field gives local audit time when a record is available.
Capture freshness and current pool settings remain unknown. `settings_drift_recorded` remains true
once the journal records drift for an operation, including after a later match.
Recording uncertainty after a backward clock change preserves the ordering
of previously recorded runner charges. An older or equal-time observation
cannot replace that baseline. The reported count remains historical.

The `stock_capability.refusals` list on every summary names the missing
completion, ownership and late-writer evidence. An unresolved outcome
requires the operator to retain the journal and charge across restart.
Neither a matching readback nor a lifted pause permits retry or rollback.

## What the durable SQLite and lineage checks establish — and what they do not

The stock-apply journal reuses the management journal's local durability
model. Its checks are LOCAL guarantees about this controller's state file;
they say nothing about the upstream Garm service.

Established, locally:

- **Owner-private storage.** The journal is created exactly once with mode
  0600 inside a 0700 directory owned by the invoking uid; group/other-writable
  parents and non-regular files are refused before any write. Initialization
  never adopts an existing file, even an empty one, or one with WAL/SHM
  sidecars already present.
- **Atomic, serialized mutation.** One connection, WAL, `synchronous=FULL`,
  busy timeout, and every state transition plus its audit row committed in a
  single `BEGIN IMMEDIATE` transaction. A crash mid-transition cannot
  half-apply a change, and concurrent local writers serialize on the gate.
- **Schema and identity pinning.** A fixed `application_id`/`user_version`,
  the exact column set, and a 64-hex random lineage recorded at creation and
  supplied from trusted configuration at open. A swapped, recreated, legacy,
  or foreign file fails closed before any mutation; a different lineage is
  rejected. After first use the journal is additionally bound to one
  controller instance identity, so a second instance cannot silently adopt
  the restrictive state.
- **One open operation per scope.** A partial unique index enforces at most
  one unresolved operation per reviewed scope, and drift flags, pause flags,
  charged baselines and the audit trail persist across restart exactly as
  recorded.

Not established — by design and by limitation:

- **Nothing upstream.** The checks prove nothing about write outcomes,
  completion, exclusive settings ownership, or fencing of native Garm UI/CLI,
  direct database sessions, delayed requests, or other controllers. A local
  journal cannot supply the adapter requirements above.
- **Lineage match is not recency.** A same-lineage raw historical copy could
  lack the newest committed rows; matching lineage detects a *different*
  journal, not a stale replay of the same one. No supported operation
  activates such a copy.
- **No anti-rollback proof against the owner.** A privileged local owner who
  substitutes an older same-lineage file or edits rows directly is not
  detected; these checks resist accident and casual tampering, not the owner.
- **Stored charging is faithfully persisted caller accounting.** The journal
  stores the caller-supplied current ledger-charged baseline durably — it
  does not verify it against physical allocation, and it never converts a
  settings observation into a capacity release.

## Capability inputs and refusal reasons

`StockApplyCapabilityClaim` presents the verified evidence an upstream
interface must supply; `AssessStockApplyCapability` returns explicit
refusals, never caller-trusted booleans:

| Refusal code | Meaning |
| --- | --- |
| `interface_unsupported` | Empty or unknown interface kind. Unknown kinds fail closed. |
| `stock_garm_v0_2_1_observe_only` | Stock GARM v0.2.1 cannot satisfy the write contract; returned even when other evidence fields are populated, so an ordinary stock PUT plus GET never appears conditional or authoritative. |
| `external_ownership_unproven` | No verified evidence of exclusive ownership of the managed settings for the exact enrolled scope. |
| `completion_proof_unavailable` | No verified evidence of an independently authoritative completion result after interruption. |
| `late_writer_fence_unproven` | No verified evidence that delayed or concurrent writers cannot still settle. |

## What a future compatible adapter must establish

`AssessStockApplyAdapter` evaluates a candidate adapter against
`StockApplyAdapterRequirement`. An adapter is `available` only with a
qualified interface, verified settings only (`SettingsOnly`), and every
requirement carrying non-zero evidence digests:

1. `exclusive_authorized_change_boundary` — prove and hold exclusive,
   authorized write access to the managed pool settings for the exact scope,
   fencing every other writer: native Garm UI/CLI, another controller,
   queued or retried requests, and direct database access. A configured
   fingerprint check is not this proof.
2. `independently_authoritative_result_after_interruption` — after any
   timeout, cancellation or restart, return the authoritative outcome of the
   exact original request from a durable receipt, not a readback comparison.
   Old settings still visible, desired settings visible, and elapsed time
   are all explicitly not completion evidence (see
   `docs/garm-management-recovery.md`).
3. `late_writer_race_prevention` — prove no delayed or concurrent writer can
   commit after an outcome is recorded. Token revocation, pausing admission,
   stopping the controller, or one process exiting does not fence admitted
   work.
4. `drift_handling` — detect external settings drift and stay blocked
   rather than apply or resume over changed state; recovery requires fresh
   evidence and explicit review, never a timer, restart, or matching GET.
5. `safe_rollback_after_known_original_outcome_and_current_state` —
   rollback only after the original outcome and the current state are both
   independently known. A previously observed maximum is history, not a safe
   rollback target; an inverse change must be re-evaluated as a fresh,
   validated plan under current constraints (the existing inverse-advice
   validator already enforces this for proposals).

Verified settings stay separated from physical allocation and teardown: the
adapter may manage an enrolled ordinary pool's bounded capacity settings
only. Runner lifecycle, placement, drain, and retirement remain with stock
GARM and the existing admission boundaries, and a settings change is never
accounted as released capacity.

An unsupported adapter returns `unavailable` and never approximates these
semantics. The built-in `StockGarmAdapterClaim` always assesses as
`unavailable` with the observe-only refusal, one unestablished-requirement
refusal per requirement, and the physical-scope refusal.

## Why the pinned stock interface cannot be adapted today

In the reviewed stock commit `154638445c3949c1958b01812f69d9a1e4d82684`,
the pool PUT accepts setting values and returns a pool object. It supplies no
client operation key, conditional generation or post-interruption result lookup.
After the handler passes authorization, the store updates the pool in a
transaction without attaching the caller context. It then reads the pool again
in a separate call. That final read or delivery of the response can fail after
the change commits. A timeout, cancellation or missing response leaves both
acceptance and the final disposition unknown to a recovering client.
[Request fields](https://github.com/cloudbase/garm/blob/154638445c3949c1958b01812f69d9a1e4d82684/params/requests.go#L163-L183)
· [GET and PUT handlers](https://github.com/cloudbase/garm/blob/154638445c3949c1958b01812f69d9a1e4d82684/apiserver/controllers/pools.go#L66-L190)
· [Store transaction and final read](https://github.com/cloudbase/garm/blob/154638445c3949c1958b01812f69d9a1e4d82684/database/sql/pools.go#L405-L432)

Both the generic pool route and the owning entity's update route can modify
the same maximum. The Runner checks admin access and the settings bounds,
then enters the store without an exclusive field owner or an expected writer
epoch. Changing the maximum or minimum idle count does not advance the pool
generation. A matching maximum and unchanged generation can therefore be
observed while the original request still has a pending write. A blind
inverse can also overwrite another administrator's newer decision.
[Generic update](https://github.com/cloudbase/garm/blob/154638445c3949c1958b01812f69d9a1e4d82684/runner/pools.go#L74-L112)
· [Repository update](https://github.com/cloudbase/garm/blob/154638445c3949c1958b01812f69d9a1e4d82684/runner/repositories.go#L354-L398)
· [Generation and update fields](https://github.com/cloudbase/garm/blob/154638445c3949c1958b01812f69d9a1e4d82684/database/sql/util.go#L580-L657)

The disposable pinned test `TestCapacityManagementMatchingMaximumBeforeOriginalCommits`
runs the generic update up to its call into the store, cancels its caller
context, and schedules an organization-route writer on the same SQLite pool.
The second writer sets the desired maximum, a GET reads it, and that writer
then sets a third value. The original request subsequently enters the actual
stock transaction and overwrites that edit at the original generation. The
test controls execution order in the fixture and uses the unmodified stock
Runner methods and store for every settings change. The existing
[`management-test.sh`](../integration/garm-v0.2.1/management-test.sh)
runs this case in the pinned PoolTestSuite.

Until an interface is independently qualified for the installed stack, the
compatibility gap stands: the controller proposes, pauses, observes, and
preserves uncertainty durably — it does not write.
