# Scheduled recovery points

Set the optional `fleet_dashboard.backups` object on the Linux writer. Omission disables capture. The destination must be a dedicated, trusted, absolute 0700 local directory owned by the service account. Separate its quota from the authority volume. The service requires a non-blocking exclusive directory lock, sync support and atomic no-replace directory rename.

| Field | Value |
| --- | --- |
| directory | Absolute destination without symlinks |
| custody_sha256 | Lowercase SHA-256 of the independently held custody record. No key material. |
| interval_seconds, timeout_seconds | 300–604800 and 5–600 respectively, timeout below interval. Ledger export also has a 30 second limit. |
| retain | 2–32 complete points |
| maximum_mib, reserve_mib | 1–8192 per set and 64–1048576 held free. Preflight requires three times the maximum above reserve. Concurrent filesystem users still require isolation. |
| observations | Include a separate SQLite observation snapshot from the configured archive. A failure with this enabled rejects the whole set. |
| loss_goal_seconds, recovery_goal_seconds | Each 1–31536000. Local planning thresholds. No installed target has been agreed. |

### Export boundary

- Only the bound active v33 writer may schedule. A separate read-only connection runs SQLite online backup in bounded page steps including committed WAL pages. The writer never hands over its transaction connection. Old v1–32 ledgers use the [separate CLI](backup-restore.md) and supported copy-only migrations. Fenced, unactivated, unbound, unknown, newer and disabled databases cannot be scheduled. Historical lane rows without the corresponding original operation proof require separate recovery review.
- Each point has a permanently disabled ledger, normalized fleet policy from the same copy, optional independent observation snapshot and canonical manifest. Observation capture uses VACUUM INTO. Its timestamp can differ from the ledger. It has no admission authority. Never copy the open main database alone.
- Verification checks lineage, active source generation, immutable disabled markers, schema, integrity, foreign keys, accounting, release evidence, lane and operator journals, response digests and policy readback. The directory name binds the manifest digest. Keep the digest and custody record independently. A local hash alone cannot establish origin.
- The private ledger contains operational history and identity pins. Encrypt storage and independently escrow the closed point outside the rolling destination under a separate custodian. No automatic transfer occurs. TLS keys, token files, identity files, deployment configuration, host journals, physical storage, stock state, local incident files and report history require independent custody. Keep them away from rehearsals.

### Before a change

Open Background job controls with the operator certificate and management bearer. Run backups and require a new digest after the request. Confirm generation, audit delta and custody before proceeding. Freeze unrelated edits and repeat review after any newer change. This is an explicit pre-change action. The scheduler cannot approve edits. GET `/admin/api/v1/backups` with fleet read access shows age, latest verified manifest, warnings, loss exposure, worker deadline and failure. Exposure starts at capture start and is rounded up. Audit delta measures sequence movement. Neither measures lost jobs.

### Isolated review and rollback

1. Recovery custodian approves receipt of the closed point and independent pin. Writer owner fences processes and queued replay. Preserve later operations, failed attempts and host evidence. Obtain a separate later original export when available.
2. On an isolated reviewer machine with no production identities, no services and a separate empty private output directory, build or supply the approved capacity-recovery binary. The isolation flag records an acknowledgement. It performs no fencing.

```sh
umask 077
capacity-recovery -isolated -point "$POINT" -digest "$PIN" \
  -later "$LATER" -later-digest "$LATER_PIN" -destination "$OUTPUT/disabled.db" >review.json
```

3. Omit both later options only if all later work will remain unverified. Verify the two pins, common history, pending writer operations, missing and changed records, charged totals and oldest unresolved event. Record missing independent custody. Preserve ambiguous originals. Use the [comparison procedure](disabled-recovery.md) for review. The command writes only a new permanently disabled copy. A failed attempt may leave a disabled file. Never overwrite it.
4. Open the report locally in Backup and recovery against the matching digest. The measured duration covers verification, disabled restore and comparison. It excludes transfer, operator decisions, independent reconciliation and service restart. The imported report is advisory and untrusted. Record independent witness times under #1023.
5. Host and stock custodians separately verify original ownership, intake fencing, storage and new complete post-barrier observations. Stop for unknown work, stale evidence, incompatible binaries or missing custody. Keep all charges. A release reviewer separately approves any rollback of compatible code and configuration against the preserved original under #53. Never point a service at the review database.

### Synthetic review record

| Observation | Expected decision |
| --- | --- |
| Committed WAL change through sequence 41 while capture runs | Use the validated snapshot boundary. Review all changes after it. |
| Interrupted .capture directory or failed directory sync | Quarantine staging as sensitive. Recheck the destination and independently held digest. Never promote a temporary file. |
| Damaged latest copy or stale manifest from another generation | Reject a digest or lineage mismatch. Flag old generations. Preserve the previous verified point. |
| Low space or unknown entries | No space-making deletion before publication. Investigate warnings before pruning. Only verified, superseded, recognized sets are eligible. |
| Later export contains a new charged original at sequence 42 | Missing in restore. Keep charged and obtain the original owner journal. |
| 90 second local time goal | Estimate only. No witnessed recovery time recorded. Never count automated comparison as an operator exercise. |
