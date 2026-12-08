# Installed local settings-journal custody (read-only)

This opt-in is a cooperating-process fence for the protected supervisor on one
Linux host. It gives the supervisor exclusive custody of a particular local
lock and proves that its exact bound settings journal still matches the
independently retained checkpoint. It **does not** fence other stock writers or
settle, retry, roll back or classify an accepted stock request. It gives no
permission to switch on mutations. Legacy installations remain unchanged with
this option omitted.

## Before selecting the mode

1. Finish reviewing the existing official journal and stock writer incident
   history. Retain any unknown intent and the original storage; don't pick a
   matching old/desired setting to make an uncertain operation disappear.
2. Outside the journal backup and restore domain, retain a canonical absolute
   root-controlled private config and pre-provision a separate, empty, regular
   mode-0600 lock file. The same host-local filesystem object must be mounted
   to all participating supervisors; root controls all its ancestors. Do not
   copy, periodically recreate, rotate or include that object or its reviewed
   configuration in journal backups. This is not a cross-host or distributed
   lock. Do not run a legacy/nonparticipating settings writer concurrently.
3. While all local mutation sources are fenced offline, use the existing archive
   binary's inspection command against the reviewed current source. It reads
   the committed SQLite view, including WAL, and emits only a bounded versioned
   digest, local file identities and the unresolved count. The v2 checkpoint
   binds the complete SQLite schema catalog and validates the exact sequence
   namespace as well as the journal records. A v1 digest cannot authorize even
   read-only startup with this format. Independently review the original source
   before capturing its v2 checkpoint; do not repin to bypass a mismatch. It refuses an unbound, historical archive,
   unsupported schema, missing file, or occupied custody lock. It does not
   provision a journal or make a checkpoint current merely by reading it.

   ```sh
   garm-journal-archive writer-checkpoint --source "$journal" \
     --lineage "$retained_lineage" --lock "$protected_lock"
   ```

4. Use the output `lock_device`, `lock_inode`, `journal_device`, `journal_inode`
   and `checkpoint_sha256` in the
   independently retained reviewed `capacity-managed-writer` config:

   ```json
   {
     "read_only": true,
     "local_custody": {
       "lock_path": "/absolute/protected/path/settings.lock",
       "lock_device": 0,
       "lock_inode": 0,
       "journal_device": 0,
       "journal_inode": 0,
       "checkpoint_sha256": "<reviewed digest>"
     }
   }
   ```

   The numbers shown are placeholders, not accepted defaults. Keep the rest
   of the existing boundary and TLS configuration. `local_custody` with
   `read_only: false` is rejected. The journal connection is also opened with
   SQLite read-only and query-only modes rather than the ordinary writable
   opener. Explicit stock login still uses the existing authentication route;
   no stock settings write API or GARM-wide lock is added.

## Restart and refusal

Startup takes the existing exclusive lock before opening its journal handle.
The protected Service verifies the exact same pinned snapshot before opening a
new authenticated session and before publishing its handler. The lock stays
held through suspension and subsequent Resume, and across local journal checks;
closing the owner releases it. A forced close does not attest handler drain or
remote completion. The service does not auto-repin or initialize a
journal on refusal. Replacing the source inode invalidates the retained pin; an
in-place rollback of committed history cannot reproduce its retained digest.
The full logical snapshot is checked rather than treating the inode as proof.
A historical
archive remains inspection-only even if its contents happen to match.

Observe local process ownership, listener state, journal uncertainty and
upstream completion separately. If another local owner holds the lock, leave
it and the current listener untouched. If the lock identity, journal or digest
changes, preserve original files and investigate; do not regenerate the pin to
make startup pass. Changed device identity after storage relocation also
requires independent review. This gate cannot detect restoring or replacing
all independently trusted pins and storage together, and does not defend
against a privileged actor able to modify that trusted setup. It does not
continuously attest local file state after the handler is published.

An unresolved original request stays unresolved across both clean startup and
rollback refusal. Stock GARM does not expose an authoritative original-operation
receipt or prevent work admitted before cancellation from committing later.
Until a supported installation proves those properties, keep stock settings
observe-only. With fixed pre-enrolled stock pools, the controller can leave
settings unchanged and enforce provider-owned policy at its own qualified
admission boundary. Neither this read-only mode nor a matching GET qualifies
that separate write or admission path.
