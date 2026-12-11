# Unattended replenishment: allocation-lane state machine and failure/recovery contract (#916)

The #917 controller path supports one shared slot, one independently journaled
provisioner per enrolled host and demand from approved stock repository pools.
Installed automatic generation birth is incomplete. The #915 pilot prepares
allocations in advance and has a separate disposable acceptance procedure.

## Running the repository candidate

Build the guarded binaries with CGO enabled or export the `native-owner-artifacts`
Docker target. Run the existing `deploy/guarded-dir/renderdisposable` renderer.
Use the following files from its output for the unattended configuration.

- `tier1-writer-lanes.json` contains a host template for each pool and zero
  ready allocations. The two per-host owner client certificate leaves must
  already be enrolled in the writer activation. Provider, pool, repository,
  group and host must match those original scope bindings.
- `hosts/<host>/lane-provisioner.json` serves one local host. Run
  `capacity-dir-lane-provisioner check CONFIG` to validate configuration
  wiring. It makes no host or network changes. The example is disabled,
  uses disposable identity material and has no real external credentials.
  Configure the separately reviewed GARM and GitHub read endpoints,
  credential file paths, provider names and mTLS trust for qualification.
- The gateway's `active_tier1_writer.guarded_dir_lane_pools` contains the
  onboarded stock pool IDs. A fresh unattended group uses this list for all
  its gateway scopes. Each issuer call obtains the exact reserved request
  and constructive custody permit through the writer. A pool cannot also
  have a static `guarded_dir_intents` entry.
- The static unit `systemd/garm-dir-lane-provisioner.service.template`
  runs `check` before `run`. Install it only on the local storage host under
  the reviewed platform boundary. It needs the backing and mount directories,
  loop reservation root and a private ext4 reservation root. Leave the service
  stopped until separate installed approval. Process restart resumes the
  durable journal. Stop it before restoring the writer or its external
  authorities.

The daemon reads stock candidate pools, resolves workflow definitions through
GitHub and checks both numeric allowlists. It checks the enrolled host's
onboarding digest and local readiness before reservation. An operator
pause/drain marker holds new effects. Writer pause and lifecycle gates still
govern grants and occupied runners. The writer records the lane's exact pool,
request key and queued job before storage mutation. Provisioners seal only
after the writer's exact reservation row reports verified release.

## Physical successor boundary

The installed allocation path currently stops at missing independent
generation preparation. `dircustody.AllocateLaneStorage` retains one durable
storage intent per owner incarnation. Offering a retired incarnation for a
new operation produces `successor_owner_unavailable` and preserves both
journals and any capacity charge. New allocation-specific identities cannot
be derived from a lane ID.

A physical generation must satisfy all of the following existing contracts.

1. `internal/dircustody/allocate_linux.go` consumes the exact native server
   key, owner epoch/scope, domain and policy digest **before** allocating storage.
2. `internal/dirfence/fence_linux.go` accepts promotion from its independent
   promoter only after the complete staged allocation exists. It requires the
   exact prior allocation and fresh owner, domain and storage identities.
3. `internal/dircustody/platform_linux.go` binds the exclusion digest to the
   allocation digest, paths, actual loop disk sequence and device-filter
   cgroup. Intake and egress continuity are also allocation-specific. These
   proofs require the respective protected services and signing identities.
4. `cmd/capacity-native-domain/dir_owner_linux.go` checks the original staged
   allocation and reads an independently issued capsule attachment before
   invoking `BirthGuardedDirCapsulePool` inside the fence. This entry point
   cannot prepare the input identities, exclusion pin or attachment on
   demand. The ext4 stage accepts an already provisioned native server
   certificate/key and an otherwise pristine daemon state.

The existing RPCs provide independent verification of an enrolled allocation.
There is no implemented host workflow that prepares those inputs together,
advances the independent authorities and starts a fresh protected owner after
the preceding verified release. The repository-side writer test substitutes
those authorized physical effects. Installed unattended turnover requires
that producer and separate disposable qualification.

## Recovery

Read the classified host hold in `journalctl -u garm-dir-lane-provisioner`,
the current epoch in `lane.json` and the writer's reservation state. Normal
capacity contention is retried without consuming the failure budget. Lost
acknowledgements replay the same operation and work identity after restart.
For an unavailable host or pause, restore eligibility and let the next poll
resume. For an exhausted phase or a missing successor owner, retain all
journals, check the protected authority for that exact operation and keep
the lane held. Never reset a journal or release a slot based on elapsed time,
a missing registration or an empty queue.

An unused grant for staged storage keeps its charge after expiry. The writer
can bind that same grant to an authenticated stock CREATE after observing the
original queued repository job, eligible pool, pending stock instance, current
custody and shared capacity. Stock GARM can hold the job lock for that
repository while creating its runner. A foreign lock or competing candidate
for a repository-locked job keeps the lane held. Once the writer records the
stock registration, retries must present that same original command. A recorded
dispatch uses its original recovery path. Retirement still requires a positive
receipt for the same allocation.

For a new allocation, the writer checks the fixed policy revision and the
custodian's independently reported allocation and measured exclusion digest.
The custodian signs that exact policy and allocation in its short-lived lease.
The writer verifies the binding again for grant issuance, placement and native
start. Restart restores the previously enrolled route from the ledger.

## Scope boundaries (from #916)

- Reuse: demand/eligibility (`brokerinput`, `capacitybroker`), capacity
  ledger (writer `admission`), `dircustody.AllocateStorage` with its durable
  phase intent, `EnrollGuardedDirGeneration`, protected stock/broker
  commissioning (`stockjit`, `dirintake`), pause/drain, rollout policy.
- Never: signing power moves into the controller or broker; repo/pool
  onboarding becomes automatic; arbitrary shared workflows; unverified lane
  fallback.
- In-flight allocations count against shared capacity; unresolved charges
  hold; retries bounded; hold reasons surfaced.

## Actors and trust

| Actor | Role | Keys |
|---|---|---|
| Writer (existing) | capacity ledger, grants, placement, generation enrollment, release | writer authority (existing) |
| Lane provisioner (NEW, default-off) | watches admitted demand + headroom, stages allocation, enrolls generation, commissions authorities, hands the lane to the writer | NO signing keys; holds only operator-granted enrollment credentials it cannot mint |
| Custodian / fence / intake / exclusion (existing) | independent authorities | their own seeds (existing) |
| Operator | one-time host + repo/pool onboarding; commissioning policy | unchanged |

The provisioner is a reconciler, not an authority: every mutation it
requests is separately authorized by the existing signed paths (writer
admission under the writer's authority; custodian/fence/intake under their
own keys). Losing the provisioner never loses custody: every object it
creates is resumable from its own durable journal with no provisioner
involvement.

## Lane state machine

The provisioner uses a per-host directory lock, synced phase intent and atomic
rename. The writer uses BEGIN IMMEDIATE for authoritative accounting. A lane is keyed by `{controller, group, host-candidate}`.

```
                 demand admitted, host eligible, headroom proven
                                  |
                                  v
   [DEMANDED] --reserve(grant via existing writer admission)-->
   [RESERVED] --AllocateStorage phase intent (durable before any write)-->
   [ALLOCATING] -- backing/loop(/dm)/mount records complete; probe positive;
                  generation enrolled (EnrollGuardedDirGeneration, fresh
                  domain generation chained on previous) -->
   [ENROLLED] -- writer guarded-dir route attach (RequirePolicyPins) -->
   [ATTACHED] -- stock JIT registration + broker commission (protected
                commissioning; positive authenticated identity only) -->
   [COMMISSIONED] -- placement admits; CREATE -> START (existing writer path) -->
   [RUNNING] -- intake settles; job completes; drain; STOP/DELETE -->
   [RETIRING] -- storage retirement receipt (existing custodian path) -->
   [RELEASING] -- exactly-once release (existing) -->
   [RELEASED] -- lane record sealed; scope returns to DEMANDED for the next
                queued demand (same host or another enrolled host)
```

Terminal/held states (all preserve any existing charge):

- `HELD(reason)`: any phase fails closed with a classified reason
  (headroom_lost, allocation_phase_hold, generation_enrollment_rejected,
  commissioning_refused, authority_unavailable, pause, drain, policy_denied,
  boot_mismatch_requires_reconciliation, withdraw_* classes from #915).
- `SEALED`: RELEASED; immutable.

## Failure/recovery contract

1. **Idempotency**: every transition is keyed by a deterministic operation
   id derived from (lane key, phase, writer sequence). Re-driving a lane
   recomputes state from its durable records; no phase reruns physical work
   unless the phase's own contract (#915) proves ownership and permits it.
2. **Lost ACK / restart**: any phase may lose its ACK or crash after
   commit. Recovery = re-read durable records + positive re-verification
   through the phase's own resumable path (AllocateStorage phase records,
   generation chain heads, commissioning receipts). Never recover by name,
   index, or pathname alone.
3. **Ambiguity**: ambiguous phases hold with a classified reason; the lane
   never falls back to a fresh object while an unresolved object may exist
   (no replacement may occupy a held charge).
4. **Bound retries**: per-phase retry budget with backoff; exhausted lanes
   hold with `retry_budget_exhausted` and surface the last classified
   failure. No unbounded retry loops against live infrastructure.
5. **Accounting**: an in-flight lane's reservation counts against the
   shared group cap from RESERVED until RELEASED or explicit operator
   release. Pause stops new lanes; drain finishes RUNNING lanes and holds
   new allocations; rollback restores pre-lane state (existing writer
   rollback semantics).
6. **Eligibility**: only rollout-admitted, onboarded-eligible hosts and
   allowlisted numeric repo/workflow IDs receive lanes; anything else stays
   `HELD(ineligible)` with the reason.

## Cross-host check (acceptance)

With hosts A and B enrolled and two approved repos sharing cap 1:
The two independent host journals share a one-runner group. The fixture runs
jobs on A, B and A. It withholds retirement evidence before each release and
checks that a waiting eligible host cannot take the occupied slot. All three
GitHub completions use the same authenticated test endpoint.

The admin-ui workflow sets `GARM_TURNOVER_BROWSER_ASSETS` to the built React
assets and runs `TestUnattendedTwoHostThreeJobTurnover`. Chromium opens the
real dashboard on that writer's SQLite ledger. It checks the final zero
balance, all three release records, and each completed job's host, numeric
runner, profile revision and measured CPU and RAM. The owner fixture supplies
the counter samples and the custody fixture supplies signed storage evidence.
Physical-host qualification is tracked separately.

## Rollout gate evidence (separate milestone)

Automated collection/authentication of installed binary measurements,
signed receipts and GitHub job evidence is a distinct milestone and does not
block the independently verified disposable pilot (#907's manual gate
remains until then).

### Upgrading an existing #917 journal

Keep the complete per-host journal and writer database with their original
operation IDs. A released historical row can remain in place. A live legacy
row without its authenticated pool, request-key binding or resource snapshot
blocks new reservations and planning with `legacy_lane_reconciliation_required`.
The writer preserves the old row and index. A provisioner with an old allocation
phase record must verify the exact durable writer reservation before performing
any new storage effect.

Before upgrading an active pilot, pause admissions and finish retirement and
release under its original writer and independent authorities. Verify the exact
release for each live operation, then take a consistent writer snapshot and
preserve each host journal. If already interrupted on the new binary, stop new
placements and use the original binary and its matching closed snapshot and
journals for reconciliation. Keep external fences current under the existing
rollback procedure. An unresolved legacy operation requires original physical
evidence; changing a row to released or guessing its current profile would
invalidate the budget.
