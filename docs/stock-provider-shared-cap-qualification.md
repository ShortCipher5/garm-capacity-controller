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
