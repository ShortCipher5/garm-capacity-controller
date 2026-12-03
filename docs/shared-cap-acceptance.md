# Disposable acceptance: two repos, one shared slot, proven reuse

Status: operator procedure for an **already explicitly approved isolated
setup** only. It is not run by CI, not part of any merge gate, and authorizes
no production enablement, unapproved dispatch, upstream fork or manual CI run.
The offline proof (`integration/offlinestack`, mode `shared-cap`) demonstrates
the same ledger mechanics with fixture transports; a green offline fixture is
not installed acceptance.

## Scope and preconditions

- Two private GitHub repositories A and B, each with one already-enabled,
  reviewed stock GARM pool (`pool-a`, `pool-b`) on the same enrolled host,
  with distinct reviewed runner labels. Stock GARM and its provider are
  unmodified; pool settings stay fixed — the cap is enforced only by this
  controller's durable ledger, never by upstream pool-setting writes.
- The offline ledger is explicitly prepared (`PrepareOfflineStockCreateHandleJournal`)
  and the native stock bridge is constructed against it. Runtime-lineage
  stores remain refused; this procedure changes nothing about that.
- A named shared group contains both pools' host with `Limit.Runners = 1`
  (CPU/RAM bounded to one runner footprint, disk unbudgeted at group level).
- Authenticated delivery/ingestion is configured for both exact jobs: the
  demand observer reads both repos' queued jobs over the pinned managed
  transport, and each job's exact identity (repo, run, attempt, job ID) is
  recorded before starting.

## Procedure and required evidence

1. **A occupies the slot.** Queue job A. The grant cycle issues exactly one
   grant for pool A; pool A's stock CREATE redeems it through the protected
   dispatch. Record: the grant batch ID, the reservation key, the published
   opaque original handle, and the committed versioned identity receipt
   (CREATE/START operation IDs, instance UUID, generation, dataset GUID).
2. **B is denied by our cap while A holds the slot.** Queue job B. Attempt
   pool B's grant issuance. Required evidence: issuance is denied by the
   shared group cap in the ledger transaction (audit shows no grant, no
   reservation, no dispatch for pool B), while GitHub still shows job B
   queued and GARM shows no pool-B runner row — the denial is ours, not a
   scheduling delay.
3. **Original A runner and storage are independently proven retired.** Let
   job A complete naturally. The retirement flow records the root-fenced
   intent, STOP and DELETE terminal successes; the retained diagnostics join
   kernel-held namespace termination, instance absence and root storage
   accounting to the exact DELETE receipt; the running storage identity was
   rechecked at the identity boundary. Required evidence: the canonical
   receipts, the diagnostics descriptor, and `ReleaseOriginalStockRunner`
   committing the tombstone exactly once (allocated runners for the group
   drops to zero; a duplicate release attempt is refused).
4. **B starts and succeeds on a distinct runner.** Retry pool B's grant:
   issuance now succeeds, pool B's stock CREATE takes the slot, and job B
   runs to success. Required evidence: B's reservation and handle name a
   distinct runner and incarnation (never a same-name substitute for A), the
   group accounting shows exactly one charged runner throughout, and A's
   tombstone remains immutable.

## Abort conditions

Stop and keep everything charged if any of these appear: a grant for pool B
while A's charge is held; a release without the complete canonical chain and
fresh retained diagnostics; a second release or any double credit; a runner
whose identity cannot be tied to its committed receipt; or any ambiguity
about which physical instance or dataset was retired. An ambiguous outcome
is a charged unknown, never a retry.

## What this does not prove

Sustained multi-repo fairness, weighted sharing, pools beyond the reviewed
pair, storage backends other than the qualified ZFS path, or any production
rollout. Those remain separate qualified work.
