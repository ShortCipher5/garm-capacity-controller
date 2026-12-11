# Unattended replenishment: allocation-lane state machine and failure/recovery contract (#916)

Status: design contract for the separate #916 workstream, now partially
implemented on the #917 draft lane: the lane state machine
(`internal/laneprovision`), the writer runtime lane-attach RPC
(`RouteGuardedDirLaneAttach`, config-pinned provisioner callers only,
exact-original supersede rule, full reuse of the config-time enrollment
validation), the production effects (`ProductionEffects` against writer
planning state + lane-attach + host-local `dircustody.AllocateStorage`),
the `DriveDemand` production entry point, and the default-off
`capacity-dir-lane-provisioner` daemon. #915's pre-enrolled one-shot lanes
remain the only qualified live path; nothing here is installed-approved.
Production success means: one-time host and stock repo/pool onboarding,
then repeated demand-driven turnover with no operator preparing each
replacement runner.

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

States are durable; transitions are idempotent under a per-(scope) BEGIN
IMMEDIATE journal lock. A lane is keyed by `{controller, group, host-candidate}`.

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
A runs job 1 and releases; A is then marked ineligible for new allocations;
job 2 must run on B with no pre-staged replacement. Negative: A's
retirement unproven -> B stays pending even when eligible. Mirrored in CI
fixtures (no live hosts) and proven installed separately.

## Rollout gate evidence (separate milestone)

Automated collection/authentication of installed binary measurements,
signed receipts and GitHub job evidence is a distinct milestone and does not
block the independently verified disposable pilot (#907's manual gate
remains until then).
