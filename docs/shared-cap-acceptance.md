# Disposable acceptance: two repos, one shared slot, proven reuse

**Installed qualification is blocked.** This is an evidence plan for a
separately approved isolated installation, not permission to dispatch, retire,
release, change a pool, or run a hosted workflow. Current code deliberately
refuses runtime-lineage ledgers at the native stock CREATE and release
boundaries. No installed executable prepares the isolated v2 handle journal
or supplies the qualified native CREATE, current-incarnation and retirement
chain. The `integration/offlinestack` `shared-cap` case uses fixture transports
and exercises B only through ledger placement. It is not an installed runner
or GitHub job test.

## Declare and qualify the scope first

- Independently review the exact controller, provider, unmodified stock GARM,
  Incus and runner artifacts; immutable source/build identities; repository
  IDs and fixture workflow commits; and the original stock provider routes,
  native owner, project, host and resource profiles. Use two dedicated private
  fixture repositories, A and B, with isolated enabled pools and distinct
  reviewed labels. Every required job label must match its exact intended pool
  and unrelated runners must be excluded. Keep stock pool settings fixed.
- In the ledger, pin one named group covering both repository pools on the
  enrolled host, the policy revision, and a total runner limit of one. Record
  the other limits and charged supply. If claiming the one-runner count rule
  is the reason for refusal, independently show the same B request would fit
  CPU/RAM/disk and every non-group cap and placement prerequisite while A
  holds its charge; if several group limits bind, report the exact group
  resource envelope, not an isolated runner-count result. Group-level disk
  is not budgeted by this policy.
- Preserve an independently reviewed declaration before A starts, including
  the scope digest, acceptance window (1–300 seconds after independently
  verified release), abort conditions and sources for GitHub, ledger and
  retirement evidence. Bind numeric run/attempt/job and runner registration
  IDs as they become available; do not infer registration from the same
  GitHub job read later used to prove execution.
- Do not proceed on configuration alone. Require installed and independently
  qualified original CREATE/receipt custody, job-safe retirement, owner
  exclusivity/current-incarnation evidence and qualified release. The
  offline v2 journal setup is for fixtures, not an upgrade or an alternative
  installed route. See [the original-incarnation fence and its residual
  gap](original-incarnation-fence.md), [the retirement proof
  boundary](physical-retirement-proof-boundary.md), and [installed shared
  admission and job recovery](production-handoff/isolated-qualification.md).

## Acceptance sequence (after the prerequisites are qualified)

1. **A occupies the slot.** Bind A's authenticated GARM job ingestion and
   GitHub run/attempt/job to the numeric registration, grant batch, charged
   reservation, opaque original handle and versioned identity receipt.
   Retain the original CREATE/START operation IDs, instance UUID, generation
   and dataset GUID. Observe A running before testing contention.
2. **B is denied by the named group while A holds the slot.** In the same
   interval, capture the exact B run/attempt/job queued and unassigned from
   GitHub, and independent positive evidence that the exact candidate was
   denied at the controller's shared-group boundary under the declared
   policy with A still charged. Confirm no B grant, reservation or dispatch
   was created. A generic grant refusal, elapsed queue time, a missing GARM
   row, or absence of a success audit event does **not** establish the
   reason. If the exact denial and other eligible headroom cannot be
   recovered from a qualified source, this step is unproven.

   The installed allocator currently calls ordinary grant issuance, not the
   diagnostic variant that can identify the named group's runner-count
   limit in-process. That diagnostic is not published or persisted. There
   is no installed log, API response, or ledger record that can recover
   this classification after refusal. Neither ordinary denial nor a green
   offline CI result proves the shared cap. An installed evidence source
   must bind the exact denied candidate, group, policy revision, and A's
   still-held charge before this step is qualified.
3. **A and its storage are independently proven retired.** A completes
   naturally. Retain the exact root-fenced retirement intent, STOP/DELETE
   terminal receipts, and authenticated diagnostics joining the held
   namespace termination, instance absence and root storage accounting to
   A's original DELETE. Record the immutable release and post-release ledger
   reading; distinguish actual removal, durable release and subsequent
   recovery. Do not retry an unknown release. The accounting record must
   prove no second credit, including across the allowed recovery/reopen
   sequence; a tombstone alone never proves physical teardown.
4. **The same B job starts and succeeds.** Observe the exact waiting attempt
   start on an independently bound, distinct numeric GitHub runner
   registration and original incarnation strictly after verified release,
   within the predeclared window. Capture both final successful jobs.
   Compare the ledger at the A-held, A-released and B-held checkpoints
   (one, zero, one); independently account for intervening grants and
   reservations. The group must never hold more than one charge. No rerun,
   replacement job, same-name guest, or incidental stock backoff is proof.

## Reuse the existing offline comparator

Use the [`two-repository-turnover-v1` input and command](../deploy/runtime/trusted-job-recovery/README.md#offline-comparison-did-both-competing-repositories-actually-finish)
in `deploy/runtime/trusted-job-recovery/check_turnover.py`. Capture B's
unassigned attempt while A is active and real final attempt snapshots for
both jobs. Each snapshot needs the exact attempt response and complete
unpaginated jobs response. Separately retain the independently reviewed
pre-run policy, the A registration-to-reservation binding and the
`capacity-retirement-observation-v1` receipt. Review the bundle digest
outside the capture producer.

Do not create a B reservation to fill the receipt's
`blocked_reservation_digest`, or use a self-assigned digest, a fixture
receipt or a GitHub queue observation in its place. A qualified producer
must establish how the original rejected candidate binds to that exact
waiting job without falsely asserting a committed B reservation. If no
qualified receipt is available, leave the comparison unqualified; do not
relax the format or manufacture one.

The comparator's `CONSISTENT` result means only that the supplied records
agree on job/registration identity, completion and event order. It proves
neither capture authenticity, group-cap attribution, exclusive custody,
nor safe physical release or installed readiness. The separate fixed-pool
cap-one comparator is for two attempts of one repository, not this test.

## Stop conditions

Stop and preserve outstanding charges if a second grant can escape the cap,
any authority, scope, chronology, original runner/storage identity or receipt
is missing or contradictory, or the exact charge cannot be reconciled.
Keep fixture, installed and production claims separate. This procedure
does not qualify sustained fairness, other pool pairs, other storage
backends, or production activation.
