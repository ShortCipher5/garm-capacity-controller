# Two-repository pilot pool commissioning

Use only the disposable unpublished controller. Keep stock admin access
inside the supervisor. Do not send pool writes through the gateway or
general management transport.

After the [two route reviews](managed-initial-controller-urls.md), enroll
the App credential and both repositories. Confirm the App covers only the
two approved repositories. Activate the two distinct webhook secrets and
verify real signed delivery for each repository and rejection of unsigned
and wrong-repository requests. Keep dispatch stopped.

## Reviewed inputs

Use the same root-owned mode 0600 JSON file for both pool commands. Its
`Enrollment` value is the exact completed repository enrollment plan,
including the credential revision, sorted repositories, unpublished
boundary, controller UUID and successor passthrough generation. Its
`Pools` array has two entries in **A then B** order. Each entry contains

* `RepositoryID` matching the numeric GitHub repository ID for that slot
* `ProviderName` matching the installed external provider on that host
* `Image` and `Flavor` matching the reviewed DIR route
* `TemplateID` identifying a positive, existing stock Linux template

The installed provider names must be distinct and use the provider stage's
lowercase alphanumeric and hyphen syntax. For example, use `host-a` and
`host-b` if those names were commissioned. Slot order is independent of
numeric repository order. The fixed sole tags are `garm-qual-pair-a` and
`garm-qual-pair-b`. The plan cannot supply extra tags or request a shell,
custom provider options, warm idle, or a higher maximum.

## Order and holds

1. Run `capacity-managed-garm enroll-reviewed-disabled-pools pools.json`.
   Record the two verified stock UUIDs. Each Linux amd64 pool starts
   disabled with maximum one and minimum idle zero.
2. Use the dormant managed writer and prepare both DIR birth scopes and
   the dormant shared group. Configure shared cap one and zero warm idle.
   Complete the same-generation egress transition, activate the writer,
   gateway and host services, and verify the installed readiness preflight,
   allowlisted workflow IDs and empty ledger. These are operator gates.
   The pool commands check stock generation and inventory, and cannot
   attest writer readiness. Only durable writer admission enforces capacity.
3. With no jobs queued, run `capacity-managed-garm enable-reviewed-pools pools.json`.
   Each PUT changes only enabled to true. Verify both readbacks before any
   dispatch. The two stock writes are sequential and can partially succeed.
4. On any ambiguous result, hold dispatch, pause grants, inspect both pools
   and retain all supervisor-admin journals. Each phase has one exclusive
   attempt, individual original UUID acknowledgements, and a completion
   after both readbacks. Never remove markers, replay a mutation, infer an
   acknowledgement from a list, or release a charge from an empty inventory.
   Disabling creation alone does not drain existing runners.

For manual qualification retain real signed deliveries, unattended A1 → B
→ A2 turnover, zero overlap and final charges, retirement receipts, lost
acknowledgement and stale-restore results. Verify the observed archive and
consistent ledger backup with the [acceptance tools](../qualification/guardeddir/README.md).
Retain separate evidence for the third job and any gates outside the
verifier. No installed-pair coordinator, production authorization or live
qualification result follows from commissioning.
