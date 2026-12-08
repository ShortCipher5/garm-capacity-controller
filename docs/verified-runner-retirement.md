# Verified runner retirement and shared-slot release

This document specifies the wired guarded-provider retirement path, the
authoritative source and ordering required for each evidence boundary, and the
exact contracts that are still unproven for stock GARM and Incus. It complements
[job-safe-retirement.md](job-safe-retirement.md) (why stock cannot close the
assignment race) and [physical-retirement-proof-boundary.md](physical-retirement-proof-boundary.md)
(the authenticated observation boundary).

**Nothing here enables a destructive backend call.** The guarded provider still
never issues STOP/DELETE against Incus from this path. A release frees ledger
capacity only; physical teardown of the original runner must already have
happened through a separately authorized path before any evidence of it can
exist.

## Stock external provider

When the external provider is explicitly configured with
`create_origin: "stock-provider-v1"`, its stock `DeleteInstance` callback
reports a held retirement. It does not open TLS credentials, call the gateway
by runner name, or return a successful deletion or the provider's NotFound
exit status. Stock GARM receives an ordinary provider failure; neither this
refusal nor a later missing GARM row proves teardown or frees a charge. Keep
the original allocation charged and preserve its original provider and
Incus custody. This mode cannot recycle runner slots until a separately
qualified original-incarnation and teardown source exists. The default and
explicit `prepared` modes retain their previous behavior.

## What is wired

Without opt-in, `Facade.Delete` retains its original name-scoped, intent-only
refusal. The `retirement` config + `-allow-experimental-verified-retirement`
option constructs an observerless source in production. That opt-in still
refuses physical retirement and does not create new intent, mark a reservation
deleting, or attempt release. Observerless opt-in refuses every provider
DELETE, including otherwise valid never-dispatched cancellation. Its in-process
`RetirementStatus` is a read-only
classification for already-recorded original intents, not a new HTTP API. If
there is no original intent, status is unavailable.

The following path is exercised with an explicit observer on an exact store
and declared runner class in offline fixtures. Production installs no
qualified observer. The observer-backed path:

1. Refuses a historical release record before observation or mutation. The
   shared `LookupRelease` reads records from other mechanisms; this path
   does not qualify one as a guarded provider acknowledgement.
2. Journals the held retirement intent bound to the **original creation
   incarnation** (`RequestRetirement`); a reused name never re-binds it.
3. Marks the exact reservation `deleting` (`MarkDeleting`) — fully charged,
   idempotent across retries and restart.
4. Attests slot-reuse evidence (`AttestGuardedIncusRetirement`): the identity is
   derived from the durable intent's create-evidence subject (instance
   UUID/generation, route, daemon, project, controller, epoch); the runtime
   fact groups come only from the installed
   `admission.GuardedIncusRetirementObserver`, called in the fixed order
   settlement → teardown → fence outside any ledger transaction. The source
   stamps source class, request key, identity digest, runner-class scope and
   ledger epoch itself and attests the whole evidence, so no caller can force
   a fact group true or re-bind an observation to another identity.
5. Feeds the evidence into the durable release-once transaction
   (`ReleaseRetiredSlot`): one BEGIN IMMEDIATE transaction rechecks
   classification, freshness, epoch, the `deleting` hold, the incarnation-bound
   charged row and prior tombstones, then removes the charge and writes the
   immutable tombstone. Unknown, conflicting, stale or incomplete evidence
   preserves the full charge and reports the precise outstanding gate
   (`RetirementStatus`).

Production wiring installs **no observer**: no pinned stock GARM, provider or
Incus read currently qualifies for any runtime boundary, so every runtime fact
derives unproven and the allocation stays charged with the exact reason.
The private attestation checks integrity inside the process, not the
authenticity of the observer's facts. `NewRetirementSourceWithObserver` exists
for offline qualification and disposable fixtures only.

## Evidence boundaries: authoritative source and ordering

The classifier enforces this order; the fence is established last because it
closes the conclusion the other groups support.

### 0. Identity (prerequisite)

- **Authoritative source:** the durable retirement intent's create-evidence
  subject, recorded at the original guarded CREATE (terminal Incus operation +
  verified instance identity). Never the object currently answering to the
  name.
- **Ordering:** identified first; every later observation must follow it.

### (a) Assignment closure — `awaiting_job_settlement`

Flags: `job_terminal`, `post_job_finished`, `assignment_closed`,
`start_retry_closed` (+ the operator's `one_job_ephemeral` scope declaration).

- **Authoritative source required:** (i) the controller's own broker-grant /
  exact-job completion records proving the accepted job and its post-job
  processes settled for the original runner identity; and (ii) a version-
  qualified mechanism proving no new assignment, start, retry or reconnect can
  reach that identity — covering the idle-to-assigned race and both normal
  pools and scale sets (see job-safe-retirement.md §"Concrete boundary").
- **Stock availability:** none. GARM's runner row (present or missing), the
  GitHub `busy` flag, a job-completed webhook, offline status and elapsed time
  are point-in-time observations, not a closed assignment frontier. A missing
  GARM row is explicitly not proof.
- **Missing contract:** an installed, independently qualified assignment-fence
  attestation bound to the original runner identity, plus the exact-job
  completion record for that identity.

### (b) Original process settlement — `awaiting_teardown_evidence` (with instance absence)

Flags: `instance_absent`, `processes_settled`.

- **Authoritative source required:** the original instance UUID/generation
  absent from the daemon **and** its retained PID namespace terminated — the
  shape of `nativeapi.ObservePIDNamespaceTermination` joined with the original
  successful DELETE for the native capsule backend.
- **Stock availability:** the native capsule collector exists but is
  ZFS/experimental-capsule specific and does not extend to the guarded stock
  Incus provider; stock Incus reads are name-addressed, so a 404 or a
  successful DELETE reply cannot prove the *original* incarnation is gone.
- **Missing contract:** an incarnation-addressed (not name-addressed) absence
  and process-termination observation for the guarded stock provider, retained
  across the writer's restart.

### (c) Original storage reclamation — `awaiting_storage_evidence`

Flag: `storage_released`.

- **Authoritative source required:** the original pre-START dataset name/GUID
  and the independently re-read accounting root name/GUID, joined to the exact
  terminal DELETE — the binding PR #486 adds for the native ZFS collector
  (`sameRetirementStorageIdentity`). Host-free bytes are never proof.
- **Stock availability:** none for the guarded stock Incus provider; no pinned
  read proves the original UUID's volumes were reclaimed. Other backends need
  their own independently qualified proof rather than inferred reclamation.
- **Missing contract:** a stock-provider storage observation bound to the
  original instance's enrolled storage identity (name + GUID or equivalent),
  fresh at commit.

### (d) Independent writer fence — `fence_unproven`

Flag: `writer_fenced`, bound to the identity digest and ledger epoch, observed
**after** the settlement/teardown reads and after the current reconciliation
barrier.

- **Authoritative source required:** proof that outstanding accepted work and
  old writers (the retired runner's credentials, sessions and any post-job
  process) can no longer change the conclusion — e.g. revoked credentials plus
  no live session plus a host-enforced exclusive generation, held through the
  accounting commit.
- **Stock availability:** none. Stock GARM/Incus issue no fencing token or
  generation check on writes; a process restart or matching readback never
  supplies it.
- **Missing contract:** an independent fence observation bound to the original
  identity and current epoch, observed after the reconciliation barrier.

### Charged-row identity (release precondition, not an observer gate)

`ReleaseRetiredSlot` additionally requires the charged inventory row itself to
be keyed by the scoped original-incarnation identity (the
`slot-reuse-incarnation/v1` digest over controller, source, route, daemon,
project, instance UUID and generation), seen in the current epoch, with the
teardown observation later than the row's last-seen time. The production
gateway reconciliation still keys rows by observed name; per the merged design
those rows cannot establish an incarnation match, so **a qualified inventory
producer that records the incarnation-scoped charge is part of the missing
contract** (the release transaction and schema already accept such rows).

## Replay, restart and replacement semantics

- Identical evidence replay returns the prior decision with zero additional
  credit; a mismatched replay is a conflict and preserves the charge.
- The durable tombstone or held intent survives restart. The provider does
  not acknowledge a historical release or re-attest from that record.
- A same-name replacement is recorded as an incarnation conflict at
  reconciliation and closes the barrier (`ready=0`) until lineage is resolved;
  the charge is never released to the replacement.
- An ambiguous or lost release reply remains held at the provider boundary
  until a separately qualified guarded replay receipt exists. The accounting
  transaction never releases twice.

## Fixture-only proof

The cap-of-one two-repository turnover, restart, duplicate-delivery, per-gate
hold and same-name-replacement tests
(internal/gateway/retirement_turnover_test.go) drive the wired provider path
with a **test-only observer** and a fixture-arranged incarnation-scoped charge.
They prove the wiring and the release-once accounting behavior — not any stock
evidence capability. No test fixture is registered in production wiring.

## Installed verification checklist (isolated stack, two private repos)

Prerequisites: disposable isolated stack; no production credentials; the exact
installed builds recorded. This checklist qualifies the wiring end to end; it
does not by itself qualify any evidence source.

1. Install the controller with `retirement.one_job_ephemeral_pools` listing the
   two pools and `-allow-experimental-verified-retirement`; confirm startup
   refuses the config when the flag or pools are missing/mismatched.
2. Create pools A and B (two private repos) sharing a global cap of one runner.
   Queue repo B's job; confirm it stays deferred while repo A's runner is
   charged.
3. Run repo A's one-job runner to natural exhaustion; confirm the exact-job
   completion record settles and no new assignment reaches the original runner
   identity.
4. Through the separately authorized teardown path, stop and delete the
   original instance; retain the original instance UUID/generation and storage
   identity captured before START.
5. Call provider Delete for repo A's runner. **Today this must hold fully
   charged** with the precise outstanding gate reported
   (`awaiting_job_settlement` first). Confirm no Incus STOP/DELETE is issued by
   the controller, the charge is unchanged, and no tombstone exists.
6. Restart the controller on the same database; repeat step 5 — the hold and
   reason must be identical and the charge unchanged.
7. Re-create a same-name runner out of band; reconcile; confirm the
   incarnation conflict closes the barrier and the original charge is still
   held.
8. When a qualified observer and incarnation-scoped inventory producer exist,
   repeat steps 2–4 in the authorized isolated installation. Explicitly request
   guarded accounting release for A's original incarnation through the separately
   qualified release path, not through today's stock DELETE callback. Verify that
   the guarded release credits A exactly once, B's queued job claims exactly one
   slot, and a third runner stays deferred. After restart, verify the same
   accounting tombstone and zero additional credit. Repeated provider DELETE remains held; a local
   tombstone or read-only checkpoint does not recover the original provider
   acknowledgement or prove physical retirement. Do not retry physical teardown
   or manually credit capacity to clear that hold.
9. Record every step's build, config, ledger snapshot and gate verdicts as the
   qualification artifact; a simulated or fixture observer invalidates the
   run as production qualification.

## Still-unproven contracts (exact evidence needed)

1. **Assignment/start-retry closure** for the original runner identity —
   installed, version-qualified no-restart/intake fence covering idle-to-
   assigned races, normal pools and scale sets (not a missing GARM row, busy
   flag, webhook or timeout).
2. **Exact-job and post-job settlement** bound to the original identity —
   the controller's own exact-job completion record plus post-job process
   settlement for that runner.
3. **Original process/instance teardown** for the guarded stock provider —
   incarnation-addressed absence plus PID-namespace termination, retained
   across restarts (the native ZFS collector does not transfer).
4. **Original storage reclamation** — original pre-START dataset name/GUID
   joined to the exact terminal DELETE and independently re-read accounting
   root (PR #486 shape), or a backend-equivalent qualified proof.
5. **Independent writer fence** — old writers cannot act after teardown,
   observed after the settlement/teardown reads and the current reconciliation
   barrier, bound to the identity digest and epoch.
6. **Incarnation-scoped charged inventory producer** — production
   reconciliation recording the charged row under the scoped original-
   incarnation identity (schema and release transaction already accept it).
