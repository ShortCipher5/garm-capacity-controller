# Recovering an original runner

Open `/#recovery` with the installed operator certificate and management token. GET `/admin/api/v1/runner-recovery` reads a plan. The writer lists charged items, stage, ownership and the next evidence required. Paging reads a fresh snapshot. A thirty-minute age flags possible abandonment or a stale registration. Neither age nor the plan proves absence.

The dashboard defaults to inspection. Opt in with `runner_recovery` only on an active writer equipped with the guarded DIR inventory reconciler. Authorize a specific completed original. No candidate is automatically enrolled. A new writer generation requires fresh review. Unsupported effects, orphan candidates without proven identity, failed creates and unconfirmed acknowledgements stay charged. Use the original provider and host journal to resolve them. Never issue another create as a recovery step.

## Evidence and restart

The writer records intent and the original charge, staged request, allocation, job-linked incarnation and generation. Each attempt obtains a new reconciliation barrier before collecting complete stock and host inventory. A matching active writer, fresh completed epoch, healthy ownership evidence, unchanged charge, original assignment and completion are required. The operator cannot supply this evidence. The only external action is a retirement notification to that exact enrolled owner.

The owner closes and settles intake, uses existing stop and deletion claims, and verifies native process and storage retirement through independent custody. Only the canonical writer release can free the reservation. Recovery checks the recorded release digest, original, deletion dispatch and single audit entry after every attempt, including a lost reply. It cannot synthesize a release from absence in a list.

Inspect current work and history after a restart. A claim has a two-minute readback interval. Ordinary retries back off from 30 seconds to four minutes, with at most five attempts per authorization before escalation. Pause stops further dispatch. A claimed owner operation may finish. Resume only after inspecting the original records. Disabling the worker leaves workflow state and all outstanding charges intact. A new attempt never reuses a previous inventory fence.

## Evidence age and shift handover

Inspect an item on the recovery page. Ages use the writer snapshot time.
An unknown obligation age stays unknown. The inventory age describes the
last host observation. A new barrier or lost readiness immediately makes
even recent inventory unusable. The named reviewer can request missing
evidence. No age supplies a missing receipt.

Choose **Add to handover** in the desired review order, then **Save review
order**. Transfer the file through an approved private channel. It contains
only the format version, page offset, revision and ordered opaque item
references. It omits operator actions, credentials, host and repository
names, original identifiers and authorization material. It is an unsigned
review aid. The receiving operator signs in independently, opens that page,
loads the file and selects **Recheck and restore order**. A fresh read rejects
ledger movement or different membership. Each file covers one page of up to
100 items. Recheck the original observations before acting.

After a lost response, refresh the writer in the same tab. The console checks
the original operation in the operator journal under the same actor and
generation, including receipts beyond the recent history window. An
unconfirmed result keeps mutations disabled in that review. If the tab or
authority changes, inspect the original journal independently before taking
any action. Never repeat a create on the basis of a missing acknowledgment.

## Detached recovery comparison

`TestDetachedRecoveryOutages` uses a separate synthetic SQLite source and
consistent backup for each schedule. It discards a committed admission
response, restarts, reads the original receipt, closes the source and restores
a detached copy. It checks each reservation, host, pool and global charge at
every barrier and after reconciliation. Each poll obtains a new fence before
collecting inventory. Scheduled feed returns occur after five simulated
seconds for the host and ten for the observer. Compare the reference, each
single outage and simultaneous loss. Record the source commit, fixture
revision, first safe hold and simulated readiness separately. Test execution
and installed timings remain deferred. These schedules supply no service
recovery target or authorization to activate an archive.
