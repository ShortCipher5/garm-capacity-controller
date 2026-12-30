# Native writer exclusion for the prospective gateway successor

This is a narrow alternative to the existing independent exclusive-operator
credential custody protocol, not an authorization to enable pools or dispatch
work. It requires exact independently reviewed supervisor integration before
use. Both physical root/hypervisor and the sole native writer installation
remain trusted; a malicious root can replace executables, storage and keys.
Before acquisition, independently verify the original writer has been stopped
and replaced with the reviewed new binary, and no old or second writer is open
against this ledger. The native catalog downgrade guard refuses old binaries
on a locked **or released** ledger; it is not a process-kill mechanism.

Configure only the independently verified original route reviewer Ed25519
public key (raw 32-byte lowercase hex) in the writer's private serve
configuration as `gateway_successor_review_public_key`. The default is
disabled. Its DER SPKI SHA-256 must be the exact value pinned in the retained
original E route review; the E supervisor verifies this again before effect.
Never choose a new reviewer key based on an operator request.

`capacity-tier1-writer acquire-gateway-successor-exclusion --config PRIVATE_OPERATOR_CONFIG --request PRIVATE_TYPED_REQUEST`
sends an authenticated original-operator RPC. The request is the exact
`admission.GatewaySuccessorExclusionRequest` JSON (Go field names, RFC3339
timestamps). It binds the original active paused lineage, authority, generation,
qualification, activation hash, original sole pause hash and sequence, exact
canonical successor plan hash, reviewer SPKI digest, distinct operation ID
and finite `HeldUntil` (no more than 30 minutes). The prospective proof is
rechecked with the same live SQL transaction before recording the random lock
identity. Read back the original writer using the authenticated status and
read-only ledger inspector, not a success HTTP response alone.

The exact append-only lock catalog and permanent authority trigger are
created atomically with the first lock audit row. The original v33 pause
operation journal and authority are preserved. All ordinary SQL writer
transactions and non-status RPCs are denied while held, including background
reconciliation, because zero-work pilot safety is more important than
readiness. The writer can restart and serve authenticated status and the
native read-only proof; the guarded inventory reconciler starts idle while the verified lock is held, and obtains a new fence only after release. Release closes pre-lock readiness so no stale epoch becomes eligible; expiration, an uncertain commit, clock passage or
ordinary credentials never release a lock. After a signed release, ordinary
writer activity may continue. The old v33 exact authority catalog rejects the
additional immutable marker even after release. Do not remove it.

Only after `HeldUntil` has passed, an explicitly authorized original operator
may submit `release-gateway-successor-exclusion` with a typed request
`tier1writer.GatewaySuccessorExclusionReleaseRequest`: `Release` is the exact
typed terminal claim, `Signature` its lowercase hex Ed25519 signature from the
original independent route reviewer over
`admission.GatewaySuccessorExclusionReleaseSigningBytes`. This binds the exact
lock identity, acquisition sequence, authority, lineage, controller,
generation, qualification, plan, distinct release operation ID, fresh issue
time, terminal evidence digest, terminal receipt digest, and result. Result is
only `completed` (verified successor completion journal) or
`aborted-before-intent` (native irreversible per-plan abandonment marker proving
no intent or effect). An ambiguous/incomplete effect remains held and must not
be signed as an abort. No ordinary operator unlock or early release exists.

A new lock epoch is permitted only after the preceding signed
`aborted-before-intent` release, exact same original prospective proof and
original review key, with a distinct plan and operation ID. An active,
unresolved or completed effect cannot be reacquired in this original scope.
Lock/release and their audit rows remain immutable; stale releases cannot
unlock later epochs. The supervisor must independently bind the actual signed
terminal report and receipt digest and permanently refuse any abandoned plan.
