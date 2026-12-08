> **Draft, not a release runbook.** Main at `f37ba7f186fe140d81774dcc1c8d1cb33e9351dd`
> writes SQLite schema 32. Schema 33 is the proposed next version for the
> local broker-policy receipt candidate. No version is assigned by this
> document. Do not deploy the candidate until the schema and rollback gates
> below are met.

# Broker policy receipt migration and rollback

The candidate adds an internal receipt for a controller-owned broker-policy
edit. SQLite commits the request ID, exact v1 payload digest and the edit's
committed revision together with the policy and audit record. The receipt does
not say that those settings are still current. It does not cover stock GARM
settings, certify a server or runner, enable scaling, or change the management
API. No new runtime caller is installed by the candidate.

## Assign version ownership before merge

| Owner | Required release record |
| --- | --- |
| Ledger migration maintainer | Reserve one unused version on the release branch and account for all concurrent ledger migrations. Record the predecessor, resulting schema, database compatibility tests, and v1 receipt format. If the proposed number is taken, rebase, renumber, and repeat the tests on the resulting tree. |
| Release coordinator | Record exact source commit and image or binary digests for every entry point that opens or exports the canonical ledger, including `capacity-gateway`, `capacity-ledger`, and any site-specific consumers. Include the candidate-compatible repair image and the known prior image; a tag alone is not a pin. |
| Deployment operator | Inventory every process or replay path that can open the canonical ledger, including read-only gateways, replicas, maintenance tools, restarts and probe-triggered launch paths. Record when each was stopped or fenced, which checkpoint was retained, and where later authoritative history will be preserved. Keep the identity separate from the DB and credentials out of the release record. |
| Independent verifier | Verify the exact releases on disposable data and check the planned cutover, rollback decision, and failure evidence. Mark the relevant production checks explicitly unverified until performed on the approved deployment. |

Opening an owned active ledger with the candidate gateway can migrate the store
before the server is ready, even in default read-only gateway mode and with no
receipt caller configured. A health check failure does not imply that the
schema stayed at 32. Treat starting any migration-capable image against the
active volume as part of the controlled change, not as a probe. An older
gateway refuses a newer schema; a mixed old/new deployment on that volume is
unsupported. A newer operator CLI may upgrade a newly exported artifact while
leaving its source untouched. Use the pinned v32 CLI only on a verified v32
source or input when creating, inspecting, or restoring v32 artifacts. It
cannot convert an upgraded v33 database or archive back to v32, even if no
receipt was written.

## Pre-upgrade and acceptance

1. **Rehearse on disposable data.** Pin the actual prior and candidate
   binaries. On separate private disposable copies, check that the prior
   binary assesses its verified v32 backup and refuses the migrated copy.
   Verify the assigned version and preserved policy/audit, create a receipt
   for a new request, and find that exact operation's original committed
   revision after reopening the same validated lineage. Assert neither backup
   nor restore can open as active with the matching identity. Never run
   synthetic verification writes on the production ledger.
2. **Pre-stage the incident response before the live fence or mount.** Verify
   the v33-compatible forward-fix image against disposable v33 data if one
   is available; pin its digest and confirm it preserves the receipt format
   and history. Otherwise prepare a verified stay-stopped plan. Record who
   can keep scheduling and mutations stopped, how to preserve the canonical
   v33 ledger and later history, and who can approve the next action. Do not
   begin the live change before that fallback is ready.
3. **Fence all canonical-ledger openers before retaining a checkpoint.** Stop
   writers, replay paths and collectors, and prevent read-only gateways,
   replicas, standby workloads and maintenance jobs from opening the canonical
   volume. Suspend automatic restarts, reconciliation or probes that can
   launch a process or remount the ledger. Verify the exclusion independently
   of SQLite. Keep scheduling and mutation off, record the no-new-work
   boundary, and preserve policy revision and operation evidence. Only the
   explicitly designated operator may open the ledger for the validated
   minimum needed to retain and assess the checkpoint. Neither a lineage ID
   nor a restore acknowledgment performs or verifies the fence.
4. **Retain two different recovery inputs.** Confirm the source is still v32
   through the approved read-only check, then use the pinned v32
   `capacity-ledger` to retain and assess a consistent v32 diagnostic archive.
   If the site proposes storage-level rollback, also qualify and retain a
   complete, fenced, SQLite-consistent **active** storage checkpoint and its
   separately protected identity and matching configuration. The archive is
   runtime-disabled and cannot substitute for that checkpoint. Do not copy
   only the main file of an open WAL database. See [backup and restore](backup-restore.md)
   and [runtime lineage](runtime-ledger-lineage.md).
5. **Verify the authorized cutover before resuming.** Keep all other openers
   and writers fenced while the one authorized compatible binary first opens
   the canonical volume. Record its digest, observed schema and policy
   revision, and whether any newer authoritative state could have been
   accepted. Preserve the pre-upgrade evidence. If checks disagree, keep
   mutation and scheduling off and follow the decision table. Resume only
   under the deployment's separately reviewed authority.

## Decide rollback from authoritative state

| What happened | Safe response |
| --- | --- |
| Migration was canceled and authoritative verification shows the active volume is still v32, with no writer crossover. | Keep that v32 ledger and use only the pinned v32 stack after the established operator gates. An exited process is not version evidence. |
| The active ledger reached v33, with positively verified fencing and no newer authoritative edits, allocations, operations or replay. | Do not mount it in a v32 binary. A separately approved, deployment-specific rollback may use a verified complete pre-upgrade **active** checkpoint and its matching configuration/identity, under an independently checked fence. The controller does not implement or authorize that restoration. Retain the v33 ledger and the audit trail. If any prerequisite is unknown, use the next row. |
| There was a v33 policy edit or receipt, any newer authoritative state, or uncertainty about later activity. | Keep the authoritative v33 ledger, receipts and audit. Keep writers fenced as needed and deploy a **v33-compatible forward fix** from a reviewed immutable build. It must keep the same receipt interpretation and not drop or regenerate receipts. If no such build is available, stay stopped and reconcile under a separately validated process. Do not revert to an older snapshot to make v32 start. |
| Only the `capacity-ledger backup` or `restore` artifact is available. | Use it for offline inspection only. Both `archive` and `restored` artifacts are permanently runtime-disabled. A matching identity, a reconciliation, or a successful CLI read cannot make them active. Keep scheduling off and preserve evidence. |

Never change `PRAGMA user_version` to make an old binary accept a newer ledger,
remove receipt/lineage guards, or mount the old and new active volumes under
different writers. A raw historical active copy with the same lineage ID may
pass the local identity check; the external fence and newer-operation evidence
remain mandatory.

### An uncertain policy edit

Preserve the original receipt request ID and canonical digest, and keep an
uncertain write fenced. Do not attempt lookup through the poisoned handle.
Reopen the compatible store on the same independently validated active
lineage, then ask for the exact read-only receipt through the reviewed
controller-local consumer, if one has been installed. A prior receipt is
evidence of that operation's committed revision only. No receipt, a matching
current policy, or a matching historical backup does not establish failure or
authorize a retry. The candidate exposes no public lookup or repair command.

## Evidence and publication

The local two-binary rehearsal used the exact unmodified v32 main above and
the hardened candidate, SHA-256
`9bf2aecfd91446655d3e5134d1e87ecb5c7ba98dea321955fa1fb473a905e8c4`.
The compiled v32 `capacity-ledger` assessed its pre-upgrade archive and its
offline restore, then refused the schema-33 working copy. The v32 runtime
opener also refused the upgraded copy without altering its DB bytes, rejected
both archive types, and still opened the untouched v32 test fixture. The
separate v33 fixture retained a newly committed receipt. This proves local
compatibility, not deployment fencing, live restore, or stock GARM mutation.

The docs-only draft neither applies the candidate nor reserves a schema slot.
Before merging the **code**, assign the schema slot against the target branch
and rerun migration compatibility on the resulting tree. Separately, before
the **live cutover**, verify exact release artifacts and the rehearsed
forward-fix or stay-stopped plan, and independently qualify and approve the
deployment fence and checkpoint procedure. Passing the merge gate does not
authorize the live mount or upgrade.
