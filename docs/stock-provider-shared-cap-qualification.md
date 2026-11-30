# Qualify shared-cap autoscaling without modifying stock GARM

Status: proposed release path, not enabled. Keep stock GARM and ordinary
repository pools. Do not use the stock pool settings API as an automated
shared-cap actuator. This complements the stock provider origin contract
rather than changing the prepared-provider path.

## Architecture

- Give each managed pool static settings and its own authenticated external
  provider identity. A trusted, exclusive host-side route may provision only
  after the controller atomically transfers a grant to a durable reservation.
  An independently configured Incus project cap is a final host-local limit,
  not a replacement for the cross-host ledger or the per-pool policy.
- The exclusive host authority must record the original create operation and
  immutable identity in the same project. Release only after authenticated
  retirement and a fresh authoritative observation. No name-only release,
  unknown-operation replay, or automatic adoption of existing runners.
- Pool activation and editing remain operator actions in this scope. Never
  enable the existing experimental runtime flag by removing its fail-closed
  check or by pointing it at a writable host with competing provisioners.

## Current retry boundary

The plugin in stock mode sends Create to our authenticated admission route. A request
without a grant is refused before dispatch. The separate lifecycle Delete
route cannot currently acknowledge this request as already released: no
authoritative, durable pre-dispatch record exists for that exact attempt.
An unknown or generic unavailable result cannot be mapped to NotFound.

First, exercise the existing integration unchanged in an isolated fixture.
If stock cannot resume after a refusal, qualify a repair for the specific
failed edge. Consider (a) a bounded wait before Create returns, if it fits
the stock process and bootstrap deadlines under both short and prolonged
saturation, or (b) an exact durable pre-dispatch refusal receipt validated at
cleanup. Do not treat a timeout as proven refusal. A retry must remain
guarded by the capacity ledger, independent of stock scheduling behavior.

## Test MVP scope

- The stock-mode plugin accepts the exact stock GARM v0.2.2 default Linux
  bootstrap payload for a pool without a configured proxy. Other bootstrap
  templates and configured proxies are not qualified.
- A verified create waiting for an outstanding grant can briefly wait before
  dispatch. The wait is bounded to eight seconds, and only a new durable grant
  batch is a reason to try the ordinary atomic admission again. This does not
  replay an Incus POST. Sustained saturation still fails, and a failed cleanup
  is not translated into a proven absent instance.
- Read-only original-incarnation reobservation uses the immutable create
  journal and pinned daemon/project; a same-name replacement is not accepted.
  It is deliberately not a deletion permit or credit release. Its create
  evidence is only qualified for the explicitly supported Incus version.
- The [read-only witness](../deploy/runtime/trusted-job-recovery/stock-pair.md)
  checks that the exact GitHub job completes across a sampled one-slot
  contention window. Corroborate it with the provider's full create/delete
  record to exclude transient extra allocations or manual intervention.

For the protected native route, an exact pre-dispatch refusal can be sealed
before reporting a nonsecret diagnostic marker. A later authenticated stock
error row, matching ledger epoch and scope, and a currently redeemable grant
are required to acknowledge that no create was sent. The marker alone cannot
authorize an acknowledgement or be recovered from a timeout. An acknowledged
refusal frees no reservation. The ordinary direct route does not synthesize
this proof, and a lost ACK or a replaced row remains fail-closed. This finite
handshake is not a guarantee of eventual scheduling for arbitrarily long
shortages.

The current runtime guard remains enabled. A real candidate still needs an
independently verified sole writer and authenticated physical retirement.
Do not point the offline fixture at an enrolled host or bypass that guard.

## Installed fixture versus live proof

The [installed two-pool fixture](../integration/stock-provider-installed/README.md)
runs the released GARM server and the compiled plugin as separate processes
using the real gateway, mTLS and ledger. Its forge and Incus backend are
loopback fixtures. It proves the create wire, the one-cap accounting and
observable refusal. It cannot prove real GitHub job assignment, Incus
retirement, provider retry after a live shortage or release readiness.

A confirmed stock Create with a real Incus evidence surface requires the
original CREATE observation. Replays verify a fresh observation of the same
running incarnation and do not resubmit the operation. A previously submitted
DELETE can recover its exact retained terminal record after restart. If the
operation was lost, expires or cannot be associated, leave the charge held.
A successful operation named only by project and instance name cannot alone
authorize deletion or slot release. Finish and independently exercise the
host-side sole writer, original-incarnation mutation fence and verified job
settlement before removing the default-off/live guard.

## Acceptance matrix

- Two test repositories, ordinary pools, matching workflow labels, zero idle
  floor, one disposable shared group initially capped to one runner. Hold a job
  from A, queue B and observe refusal for B while A holds the slot. Let A finish
  naturally. Pass only when the same numeric GitHub run/job/attempt for B
  starts and completes without rerun, manual cleanup, or another admission
  above the cap. Record the stock job/instance states, provider calls and
  exact Incus IDs along the way.
- Repeat with prolonged saturation, controller restart after reservation and
  lost provider response after create. Confirm one physical create per
  admitted request. An unconfirmed operation must stay charged.
- Repeat with same-name Incus replacement and a busy runner. A replacement
  is not retirement evidence and a busy runner must not be evicted.
- Verify that cleanup removed only isolated resources and revoked test access.
  Record the released GARM binary, provider build, Incus version and
  controller commit. Only an installed end-to-end run meets the release gate.
  Fixture and Incus-only tests do not meet it.
