> Runtime recovery gate: supported backups and restores preserve immutable ledger lineage and are permanently runtime-disabled. Offline readiness/reconciliation cannot activate an artifact. `capacity-gateway` refuses these artifacts even when their ID matches its independent identity file. There is no activation command or boolean bypass. The inventory/fencing procedures below remain necessary recovery research, not a supported runtime activation workflow. See [runtime ledger lineage](runtime-ledger-lineage.md).

# Consistent SQLite backup and fail-closed restore

For scheduled active v33 exports see [recovery points](recovery-points.md). The CLI primitives below remain separate.

This is a **local offline recovery primitive**, not a live production recovery
workflow or a backup service. It does not connect to Garm or Incus, stop old
writers, schedule backups, manage encryption keys, or resume a gateway. No live
infrastructure was accessed to qualify it. The `capacity-ledger` CLI wraps these
local primitives; it does not automate the live recovery procedure.

For the disabled rollback rehearsal, use the [read-only comparison and
second reviewer procedure](disabled-recovery.md).

## Local operator CLI

Build on Linux with CGO and the pinned SQLite dependencies:

```sh
go build -o ./capacity-ledger ./cmd/capacity-ledger
./capacity-ledger --help

# Existing private local ledger; cooperating writers may remain active.
./capacity-ledger backup --source /private/ledger/source.db \
    --destination /private/backups/new-snapshot.db

# FIRST stop/fence old writers, provider execution, collectors and queued replay.
# This flag acknowledges work performed separately. It does not perform or prove it.
./capacity-ledger restore --source /private/backups/new-snapshot.db \
    --destination /private/recovery/new-ledger.db --old-writers-fenced

# Read-only diagnostic on v32 ledgers and disabled v33 exports.
./capacity-ledger assess-recovery --source /private/recovery/new-ledger.db
```

The tool never creates a missing source, migrates the source in place, overwrites
an existing destination, removes existing sidecars, starts a service, changes a
gateway configuration, or enables admission. Both commands open an existing source
read-only and use the same WAL-aware SQLite export and artifact validation as the
library. Historical schema migrations apply to the copy only. Destinations and
source paths must satisfy the private-file and local-filesystem rules below.
There are no `--force`, `--ready`, reconciliation, or resume options.

Restore refuses to run without explicit `--old-writers-fenced` acknowledgement.
That acknowledgement is **not a fencing mechanism or evidence of safe recovery**.
Keep every old external execution path and queued request replay fenced. Preserve
newer dispatch/cancellation history, quarantine request identities whose complete
history cannot be recovered, and account for ambiguous in-flight work before
using the restored path. The complete operator procedure below remains mandatory.
The CLI never collects inventory and cannot verify external credentials, physical
allocation boundaries, or post-backup operation history. `assess-recovery` opens
ordinary v32 ledgers and disabled v33 artifacts read-only without migration.
The assessment reports advisory entries only.
Paginated results are separate snapshots, not a consistent global inventory.
For `assess-recovery`, exit code `0` confirms a successful read only; it
does not create a file or authorize recovery.

For `backup` and `restore`, exit code `0` confirms publication of a standalone
private **admission-blocked** artifact; `2` means invalid usage or missing
fencing acknowledgement; `1` means
failure/interruption; `3` means an uncertain result that may already have installed
the destination. Never interpret a nonzero exit as proof the destination is absent.
For an uncertain result, retain the source and backup, inspect the destination
offline, and use a fresh destination for another attempt. Errors deliberately omit
raw driver messages, source contents, and operator-supplied paths/arguments.
SIGINT/SIGTERM cancel export; the same library cancellation/durability limits apply.
Successful restore prints the mandatory fresh barrier/inventory and stopped
scheduling reminder, not a claim that recovery or external fencing is complete.

## Supported APIs

Linux, CGO, and the pinned SQLite driver are required. From code in this module:

```go
// Existing path opened read-only; no source creation or in-place migration.
err := admission.BackupSQLiteFile(ctx, "/private/ledger/source.db",
    "/private/backups/new-file-snapshot.db")

// source is an already-open *admission.SQLiteStore.
err = source.BackupSQLite(ctx, "/private/backups/new-snapshot.db")

// The original and snapshot are not overwritten. No ready Store is returned.
err = admission.RestoreSQLite(ctx, "/private/backups/new-snapshot.db",
    "/private/recovery/new-ledger.db")
```

All destination paths must be **new**. Their immediate parent directories must
already exist, be real directories rather than symlinks, and have no group or
other permission bits (normally mode `0700`). An input to `BackupSQLiteFile` or `RestoreSQLite` must likewise be a
private regular file (normally `0600`) in a private real parent directory, not a
symlink. A destination with an existing database, symlink, WAL, SHM, or rollback
journal is rejected. Use a dedicated local filesystem, not NFS. The trusted
local owner must not concurrently rename files, replace parent directories,
create destination sidecars, or independently open the new path during export.
These checks are not a security boundary against the file owner or root.

The source can remain open during backup. SQLite's online backup API captures a
transactionally consistent database, including committed WAL contents. Concurrent
cooperating writers may continue, but a backup is only a historical point-in-time
view, not a record of everything committed before the method returns. **Copying
only an open `.db` file is not an alternative.** Source readiness, reconciliation
fences, reservations, and audit history are not changed by taking a backup.

Export uses a private temporary file in the destination directory. Before
publication it checks application/schema ownership, SQLite integrity, foreign
keys, stored policy, and allocation accounting. It preserves reservations,
inventory, dispatch intents/outcomes, included cancellation tombstones, and prior audit history, then durably sets
`ready=0` and clears the reconciliation nonce and barrier timestamp. An audit
entry records `backup_created` or `backup_restored` on the copy. Owned older inputs are conservatively migrated to the running build's current schema on the copy only, preserving included cancellation, daemon-binding and CREATE-observation history and their provenance exclusions. Included tombstones are preserved; later history absent from an older backup must be recovered or old identities quarantined before replay. See [cancellation history limits](undispatched-cancellation.md).

The finished artifact is closed in DELETE journal mode with all committed data
in its single private database file. File sync, an atomic same-filesystem
no-overwrite hard-link installation, and directory sync precede success. A
concurrent exporter cannot replace the winner. A cancellation observed or failure
before installation removes staging files and publishes no destination. An
unexpected process kill can leave a private `.ledger-backup-*` staging file; it
is **not** a supported restore input or a successful backup. Keep all writers
stopped while inspecting and cleaning crash remnants.

Exports honor cancellation and have an additional 30-second bound; SQLite lock
calls can delay cancellation briefly. A busy or continuously changing large
source may therefore fail rather than wait forever. A poisoned source handle is
not backed up through its method. The file entry point cannot inspect another
process's poisoned handle or determine its external operation history; preserve
that evidence separately. An error wrapping `ErrUncertain` means installation happened but
a later sync/cleanup could not be verified. Do not treat it as success or blindly
retry over the same path. Keep the old database, inspect the named output, and
use a fresh destination for another attempt. Filesystem/hardware power-loss
behavior still requires deployment-specific qualification.

## Tier 1 writer snapshots on schema v33

Both backup entry points accept the active v33 writer ledger, including a
migrated ledger awaiting activation. The exporter checks the application ID,
lineage guards, Tier 1 schema, migration audit, saved policy and any activation
record on the isolated copy. It keeps the v33 schema, the original lineage,
operation receipts, grant and lane history, and unresolved charges. The source
retains its current reconciliation barrier. Archive publication clears the
copy's readiness, nonce and barrier timestamp and sets its runtime kind to
`archive`.

For v33, `restore` requires a disabled archive ending in the backup audit
event. Its output has runtime kind `restored` and remains disabled. Use the
original archive again for another restore. Backup rejects archived and
restored v33 inputs. Restore rejects an active v33 database. Neither artifact
can be opened by an active writer, the pre-activation opener or ordinary
`OpenSQLite`, even with the original independent identity file. Retained
authority rows describe historical decisions only.

Use `capacity-ledger assess-recovery --source PATH --limit 100` on either
disabled v33 artifact. The tool refuses active v33 ledgers, SQLite sidecars
and missing or inconsistent export markers. It checks the schema, lineage,
activation history, release evidence and charge accounting in the same
read-only snapshot. It never opens a writer. The separate writable v32
model procedure below does not apply to v33.

The JSON field `artifact_kind` identifies an `archive` or `restored` copy.
Each page includes the full `global_allocated` charge. Read that value once
across pages. The `entries` array pages through reservations only, so a
reserved lane, unused grant or other charge can contribute to the total even
with an empty array. Pass `--after` the returned `next_after` value until the
field is absent. Compare unresolved entries with independent history,
including work after the snapshot. The tool always reports
`resume_authorized` as false. Retain all external fences. A successful read
provides no authority to retry a dispatch, release capacity or resume a service.

For staged DIR retirements the exporter checks the frozen generation,
charged request, deletion claim, signatures and retained process terminal
against the recorded release time. Guarded ZFS release records must match the
physical binding and active release journal. A legacy fixed DIR retirement
whose verification keys only existed in external configuration cannot be
verified from this ledger and blocks export. Historical offline stock
release formats without the active release journal also remain unsupported.
If export refuses a ledger, keep the original, WAL and journals protected
together. Use a consistent SQLite snapshot or a clean closed, checkpointed
database for independent forensic review. Never rewrite receipts to make
an archive pass validation. Archive checks establish
historical consistency. Independent checkpoint and lineage evidence is still
needed to assess rollback or prove a live installation.

## Recovery boundary and operator procedure

A backup, including one taken from a ready source, is **never admission-ready**.
Restore invalidates fences again, even if a caller opened and reconciled the
backup after it was created. Passing SQLite integrity checks, restarting a
process, or finding an old healthy snapshot is not permission to provision.

For an offline recovery assessment of an ordinary v32 restored path, follow these steps.

1. Establish a maintenance window and stop/fence **every old gateway writer**,
   provider execution path, and collector. Preserve the original database and
   unresolved operation evidence. The restore API cannot revoke credentials,
   cancel remote work, or fence a process using a different database. Merely
   observing that the old process disappeared is not absence proof.
2. Restore into a new private path. Retain the original database and backup.
   Keep required configuration and external key versions separately; the ledger
   does not store provider credentials or encryption keys. Restrict backup
   storage and any separate archival encryption to the operator's security
   requirements.
3. Keep the exported artifact intact for read-only diagnostics. For a deliberate
   writable offline model exercise, use a separate restored path with
   `admission.OpenSQLite(path, admission.Config{})`, not `capacity-gateway`.
   Reopening does not clear the durable barrier. New `Admit` and new
   `ClaimDispatch` calls fail closed; existing reservation replay is lookup
   only, never a fresh external-execution permit. Existing dispatch intents
   continue to prohibit another claim.
4. Call `BeginReconciliation(ctx)` on the new Store **before collecting any
   observations**. Never reuse a source/backup fence or a pre-barrier snapshot.
5. Collect authoritative, fresh, complete, bounded Garm runner, Incus instance,
   and in-flight operation inventories for every configured host. Include
   resources and creating/ambiguous operations that appeared **after the backup**
   and therefore have no historical reservation. Unbounded or unresolved
   placement must leave admission blocked, not be reported as empty inventory.
6. Call `CompleteReconciliation(ctx, newFence, snapshot)`. Incomplete or
   pre-barrier views leave the barrier closed. Previously charged resources
   missing from the new view become unknown and remain charged. Observed orphans
   are charged; absence from a historical backup or a single list is not release
   evidence. There is still no physical-retirement release API. Narrow never-dispatched cancellation requires fresh ready baseline and authoritative history; a restored blocked snapshot alone cannot authorize it.
7. Keep scheduling stopped. Even a complete reconciliation changes only the
   offline model; it does not clear the permanent runtime restriction. Do not
   point `capacity-gateway` at the restored path or replace the original database
   with the restored artifact. This repository does not implement a production
   recovery or reactivation workflow.

The model trusts the adapter's completeness and identity assertions. It cannot
prove an omitted post-backup operation does not exist or recognize resources an
adapter falsely reports as absent. If the old database contains dispatch history
newer than the backup, preserve it for conservative reconciliation; do not
interpret a missing historical intent as permission to retry a create.

## Verification and remaining gates

```sh
go test -race -count=1 ./internal/admission -run SQLiteBackup
go test -race -count=1 ./cmd/capacity-ledger
go test -race -count=1 ./...
go vet ./...
gofmt -l .
```

Disposable local tests cover committed WAL state, concurrent writers and atomic
reservation/audit snapshots, source readiness/fence preservation, closed artifact
readiness, active fence invalidation on both export and restore, dispatch-intent
preservation, refusal before a new reconciliation, post-backup creating orphans,
missing-resource retention, incomplete inventories, truncated/empty inputs,
private paths, symlinks, destination sidecars, no-overwrite concurrent publication,
canceled export cleanup, and poisoned source handles.

CLI tests additionally exercise the actual built executable, required fencing
acknowledgement, argument validation before database access, missing-source
refusal, redacted errors and uncertainty handling, private standalone output,
destination sidecar preservation, committed WAL contents, historical source
preservation, and restored dispatch refusal until new complete reconciliation.
Schema-three binary tests preserve unknown dispatch operation/resource correlation,
105 permanent cancellation tombstones (including keys outside the 100-entry read
view), migration exclusions, and exact idempotent cancellation replay while blocked.
Both historical v1 and v2 ledgers are exported/restored through the compiled CLI;
the source bytes stay unchanged, only the copy migrates, and legacy exclusions
still prevent cancellation after a new complete baseline. A source collector fence
survives backup but is rejected by both artifacts; incomplete and pre-barrier
inventories cannot reopen either artifact. These tests do not simulate or prove
external fencing, missing post-backup history recovery, or real host completeness.

Not qualified: real Garm/Incus recovery, old-writer fencing, adapter inventory
completeness, hard power-loss/process-kill fault injection, hardware durability,
large-database performance, remote archival/encryption/retention, scheduling,
operator authentication, or a live gateway service. These model tests are not
production acceptance.


## Schema-four daemon-binding history

Current artifacts retain immutable daemon bindings, their audit-sequenced dispatch
provenance and legacy charged-host binding exclusions. Historical source files
remain read-only and are upgraded only in the new copy. Neither a copy nor a
fresh baseline may silently bind a historically charged unqualified host. See [binding upgrade and
open live-recovery gates](durable-host-bindings.md). Runtime expected-lineage and
external old-writer fencing are still separate qualification requirements.

Schema-five artifacts also preserve the immutable original-CREATE observation
journal and binding-audit association. The [journal's recovery limits](create-observation-journal.md)
apply: observations absent from a historical backup are not reconstructed by
migration, and stored terminal observations are not release or fencing authority.
The offline file exporter accepts owned schemas from version 1 through the
running build's `sqliteCurrentVersion`. It inspects sources read-only and migrates
only the new exported artifact.


## Loss of the canonical writer

A recoverable service interruption and permanent loss of the authoritative
ledger have different recovery procedures. For an interruption, recover the
original durable database including its WAL under the original ownership,
verify the independent writer generation and original custody heads, and
follow the [operator runbook](../deploy/guarded-dir/OPERATOR_RUNBOOK.md#upgrade-recovery-rehearsal-and-rollback).
Acquire a new reconciliation barrier before collecting the complete bounded
inventory. Preserve uncertain operations and keep their charges.

If only an older archive survives, keep admission and external replay fenced.
An inventory alone cannot reconstruct later claims, accepted requests, one-use
registrations or releases. Keep the assessment and all newer independent
records. Escalate permanent loss to the site authority. The supported route
is to recover the original state from independently retained storage.
A future design that issues a replacement writer from a restore would need
an independently durable post-snapshot operation log, proven revocation of
all old writers and credentials, a complete identity-preserving replay
contract and an approved failover drill. No existing CLI flag supplies that
authority. An empty replacement ledger cannot inherit charged capacity.

## SQLite pressure and maintenance review

Open **Database health** on the authenticated fleet reader or GET
`/admin/api/v1/database-health`. The console and metrics read memory only.
Every 30 seconds the supervised sampler spends up to 250 ms of context
per SQLite connection on page metadata, journal mode and optional frame
progress. It uses three file stats and a filesystem capacity query per
database, one indexed archive settings row and cached backup metadata.
Overall worker timeout is three seconds. Kernel I/O and native lock waits
can overrun cancellation. There are no table scans or forced checkpoints.
Only a verified SQLite NOOP instruction is eligible for progress sampling.
The archive uses its read handle. Read-only engines can refuse WAL progress.
Absent sidecars count as zero bytes. Unknown readings stay unavailable.
These asynchronous observations cannot prove integrity or safe release.

Optional fleet dashboard field with defaults (zero selects the default)

```json
{"database_health":{"min_available_bytes":1073741824,"growth_bytes_per_second":1048576,
"pending_frames":4096,"mean_wait_us":50000,"mean_duration_us":250000,
"reader_seconds":60,"busy_events":1,"samples":3}}
```

Use 2–30 consecutive samples. The last 30 samples and cumulative counters
reset on process restart. A gap above 75 seconds or clock regression breaks
the streak. The metrics timestamp lets consumers reject stale data.
Growth uses the combined footprint change divided by elapsed seconds.
Transaction waits include local connection acquisition and retries.
Durations cover completed transaction lifetimes including rollback.
Busy counts include observed SQLite lock errors, excluding internal waits
that the driver resolves. Reader counts cover this process's instrumented
read paths only. Continuous activity can include several overlapping reads.
An external reader may be invisible. No archive producer means no writer
timings there. Backup age uses verification time and the warning compares
exposure since snapshot start against the configured loss objective.

| Synthetic observation | Review |
| --- | --- |
| Reader activity 120 s, WAL frames 5100 → 6400, copied fixed at 400 | Compare reader overlap with backup and report windows. Stagger optional exports. A large reused WAL alone proves nothing. |
| Four lock errors per interval, acquisition 95 ms and duration 8 ms | Check concurrent writers and storage contention before changing any workload. |
| Disk reserve 240 MiB and falling | Escalate to storage immediately. Inspect archive retention independently. Arrange capacity and preserve the ledger. |
| Missing copied frames or a stalled worker | Treat checkpoint status as unknown. Check engine support, sampler freshness and access. Never probe with a passive checkpoint. |

Before disruptive work name a storage owner and independent reviewer,
record the sample timeline and affected service, secure a verified consistent
recovery point in separate custody and review rollback compatibility.
Obtain separate change approval. Fence old writers and provisioning, account
for idle runners still able to take work, and reconcile against fresh
post-barrier evidence. Stop for missing custody, low recovery space,
unresolved inventory, uncertain writers, incompatible restore or stale evidence.
Preserve the complete database and sidecars. Never truncate a WAL, remove a
sidecar or reclaim charges to relieve pressure. Confirm a disabled restore,
compare the audit head and recheck disk and reader evidence before a
separate resumption decision. The dashboard provides no maintenance command.

### Audit range and outstanding obligations

For #1217 and #1219, use `compare-recovery` on a finalized disabled restore
before any simulation mutates it. Supply a later independent archive from the
same lineage when available. The comparator checks the complete sequence from
one through SQLite's audit high water mark, including the export suffix, and
compares the source prefix. It reports writer generations where available
(v33). A generation regression or a changed obligation set under an unchanged
audit head fails comparison, even with equal allocated totals. An older input
that needs migration is still eligible for an isolated disabled export.
Comparison rejects gaps even on a migrated copy.

A dense sequence cannot prove that an owner did not rewrite the database.
Keep independently pinned recovery points and verify external ownership.
An unchanged historical charge is still unresolved. The Linux SQLite
regressions in `internal/admission/recovery_integrity_linux_test.go` compare
the same synthetic ledger before and after a pending write commits, inject
journal loss and substitute a same-cost identity. Record revision, comparison
output and any uncertainty from the run. Execution remains deferred.
