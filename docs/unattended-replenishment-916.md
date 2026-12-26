# Unattended replenishment: allocation-lane state machine and failure/recovery contract (#916)

The controller replenishes approved stock GARM pools from queued repository jobs.
The writer charges each reservation against the configured group, repository,
pool and host limits. A separately commissioned host service can create the
first physical generation from an empty host and prepare a successor after
verified release. The services are default-off. The installed two-host
qualification is a separate deployment gate.

## Running the repository candidate

Build the guarded binaries with CGO enabled or export the `native-owner-artifacts`
Docker target. Run the existing `deploy/guarded-dir/renderdisposable` renderer.
By default it renders one repository pool on each of two servers. Pass
`--four-routes` to render both repositories on both servers. In that layout
`four-pool-routes.json` lists the four pool registrations, their physical hosts,
and the commissioning and provisioner files for each installation. Each pool
has its own native daemon identity, mTLS clients, generation fence, journal and
retirement keepers. Pools on one machine share its physical inventory, device
registry and host budget. Stock GARM must register all four pools with their
original repository and candidate labels. Set the common group's runner cap to
one if only a single runner may be charged across both machines.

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
- `hosts/<host>/platform/birth.json` configures the protected local host
  producer. Validate it with `capacity-dir-lane-birth check CONFIG`.
  The provisioner runs as its own unprivileged account. Its Unix socket
  checks the caller's kernel-reported UID and the client checks the root
  server UID. Only the host service receives physical storage access and
  the separately enrolled fence promoter credential.
- `hosts/<host>/roles/` contains the host-specific enrollment material for
  the generation fence, retirement keepers, storage custodian, exclusion
  authority, native owner, intake broker and egress guardian. Install each
  private credential under the account and protected path required by that
  service. Commission the fence and keeper stores on independent devices.
- The provisioner systemd template runs `check` before `run`. Install the
  birth socket and service, genesis path unit, fence and role services under
  the reviewed host boundary. A qualified site supplies its current kernel
  measurements, storage paths, cgroups, trusted runtime binaries, AppArmor
  profile, authenticated GARM and GitHub access and operator-approved
  enablement. Disposable keys and addresses are for fixture validation.

The daemon reads stock candidate pools, resolves workflow definitions through
GitHub and checks both numeric allowlists. It checks the enrolled host's
onboarding digest and local readiness before reservation. An operator
pause/drain marker holds new effects. Writer pause and lifecycle gates still
govern grants and occupied runners. The writer records the lane's exact pool,
request key and queued job before storage mutation. Provisioners seal only
after the writer's exact reservation row reports verified release.

## Commissioning a host before its first reservation

Install the original protected hardware identity, native certificate and key,
host-specific stock scope, and separate commissioner, birth-client and native
owner TLS roles. Verify the machine ID digest independently at the site.
The disposable machine digest and observer credentials are fixture values.

Run `capacity-dir-onboard setup-birth --apply HOST_CONFIG` once on the
reviewed host. This checks the host kernel, AppArmor, cgroups, storage
headroom, signer separation, protected service order and preserved mounts.
Create the protected ext4 state roots from the installed configuration.
The private birth journal is mode 0700 owned by root. The public handoff
directory must exist in a root-owned, non-writable-by-others path readable
by the isolated role accounts. Fence genesis uses owner-private 0700
directories for both databases and the immutable records, with the head
database on a distinct device. Configure each role's private state root
before starting its service. The setup command records
`commissioned_for_birth`. Custody, fence and native-owner proofs
specific to a physical allocation become available after that allocation exists.

The read-only `garm-dir-initial-commission.service` uses the
`capacity-dir-lane-birth commission` entry point. Its authenticated TLS
response binds a fresh observer challenge, the current machine boot, the
first request key and the commissioned pool and repository to the native
private key. The host records that exact scope on protected ext4. The writer
and gateway receive only the observer credentials in
`hosts/<host>/prospective-enrollment.json`. The dedicated birth client
requests a reservation from the same writer ledger that accounts for
runnable lanes. Physical ownership, custody, live fence and stock scope
must all verify before the first allocation can accept a runner.

## Physical successor boundary

1. The host birth service reads the exact reservation from the writer. It
   checks the numeric job, commissioned scope, current boot and activation.
   For a successor it verifies the immediately preceding released original
   and its signed terminal evidence before staging. The service persists
   generation-specific Incus key material, native domain and owner incarnation
   under the original reservation key. A retry uses the same material.
2. The #915 storage stage allocates the backing file, loop device, ext4
   filesystem and mount. The host checks the actual device identity and
   mounted filesystem before installing the enrolled Incus certificate and
   private key. It verifies the device filter and AppArmor measurements and
   publishes the allocation and enforcement evidence in immutable handoff
   records. The provisioner receives only public allocation evidence.
3. The fence validates a separately commissioned first generation against
   its configured host identity. A successor must extend the exact current
   generation, introducing new owner, daemon and storage identities. The fence
   serializes promotion against constructive dispatch and retains checkpoints
   independently of a writer database restore.
4. Each protected role reads the independently authenticated current fence
   and exact root-owned handoff. The guardian creates the measured capsule
   and signs its continuity evidence. The native owner verifies the exact
   attachment and performs protected pool/image birth. The custody and
   exclusion services independently verify the original loop, cgroup and
   exposure policy. Under the required isolated process boundary, intake
   generates a Name-Constrained mediation CA for that original allocation
   and persists its private key and exact certificate digest locally. It
   presents the public CA through the protected boot path. Intake, native
   retirement and storage retirement retain their own journals and signing roles. A signed release permits retirement
   keepers to rotate to the next exact original on their independent media.

The fixture checks source behavior, including recovery of an already promoted
generation after a lost acknowledgement. Installed acceptance requires actual
loop/ext4 and device-filter enforcement, the measured AppArmor and capsule
boundary, separate-device checkpoint retention, authenticated stock runners
and three genuine GitHub job completions across the two commissioned hosts.
Preserve occupied capacity whenever a required authority or measurement is
unavailable.

## Recovery

Read the classified host hold in `journalctl -u garm-dir-lane-provisioner`,
the current epoch in `lane.json` and the writer's reservation state. A fence
restart finishes only a previously recorded exact generation proposal.
Both independent stores must prepare the same predecessor and successor
before either publishes its new checkpoint. A restored store that lost
its original hold after the other store advanced requires reconciliation.
Normal capacity contention is retried without consuming the failure budget. Lost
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
| Protected host birth service | stages original-only identities and storage, publishes public evidence, requests fence promotion | host-private native generation material and promoter mTLS credential |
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
rename. The writer uses BEGIN IMMEDIATE for authoritative accounting. The primary lane retains the original controller, group and host operation IDs. Additional commissioned pools on that host use pool-scoped IDs and separate journals.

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

See the [original runner and interruption review](original-runner-review.md) for the first-birth trace, cancellation boundaries and operator readback.
