# Guarded provider CREATE: local operator stop

This opt-in control is for the experimental one-shot final grant in #465.
It adds no credential surface, live configuration, or stock GARM pool mutation.
The operator or deployment tooling must use the existing trusted central ledger;
there is deliberately no HTTP control or production credential wiring here.

- Inspect the exact bound domain generation, including mode revision, current
  reconciliation epoch, and whether a grant has been burned.
- Submit that review to pause. The central SQLite transaction serializes stop
  with final grant issuance, so the acknowledgement means **no new grant**.
  It never means an accepted, possibly delivered grant is canceled or drained.
- After losing the reply, inspect again. If the grant was burned, do not replay
  the native call, resume that enrollment, or release the original charge.
- A fresh reviewed resume is accepted only if no grant burned, the exact host
  binding is still current, and reconciliation is ready and fresh. A delayed
  envelope bound before this resume is refused; a new envelope must qualify
  through all existing generation, role and shared-admission checks.
- A paused or rejected grant is not lifecycle or cleanup evidence. It does not
  authorize GARM to remove an instance, lower a stock pool setting, or reuse a slot.

Remaining installed gate: join this seam to the separately qualified trusted
operator/central authority with a pinned rollback-resistant installation,
and prove it in the disposable two-repository shared-cap stack. The original
one-shot generation's ambiguous grant still has no automatic recovery;
independent terminal proof and reviewed successor enrollment are separate.

## Trusted-local command

Use `capacity-ledger guarded-create inspect` from the local ledger owner with
the installed source, independent identity file, exact binding sequence and
reviewed domain, owner-client certificate and policy fingerprints. This
outputs the reviewed pause state, never the identity secret.

Stop/resume command verification is exercised against a real private SQLite
fixture. The production entrypoint does not accept a command-supplied trust
key and provisions no signer until the installed operator trust authority is
qualified against the central ledger custody. Accordingly production
stop/resume attempts fail closed. A signed review is action- and
installation-bound, expires within five minutes, must match the current
ledger snapshot, and still passes the transactional #482 checks. It cannot
replay or certify deployment readiness.
