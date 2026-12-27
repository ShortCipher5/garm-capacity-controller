# Dashboard worker supervision

Open Background jobs or GET `/admin/api/v1/workers` with the fleet reader. The ten-second view covers scheduled dashboard jobs. Admission, mandatory reconciliation and upstream collectors keep independent lifetimes. The supervisor never queues those services behind an archive or analysis task. The read-protected metrics endpoint publishes worker gauges even without report history. Labels use a fixed set of job and state names.

| Job | Schedule and retry | Evidence |
| --- | --- | --- |
| reports | Configured interval and timeout. Resume from last durable sample. | Ledger publication with optional queue observation. A planning error marks an incomplete pass. |
| backups | Configured interval and deadline, initial scan on start | Verified copy with a separate loss window. See [recovery points](recovery-points.md). |
| host-archive | 60 seconds, 5 second timeout | Bounded history replay using original timestamps and identities. |
| incidents | Configured interval, 10 second timeout | Oldest available host observation if complete. Mute count covers open handoffs and maintenance windows. |
| sizing | Wait 30 seconds after a pass, 15 second timeout | Expiring trial lease. A failed refresh cannot extend a preference. |
| recovery | Wait 15 seconds after a scan, 75 second timeout | Inspect the recovery journal for the selected original, attempts and canonical release. |

Only the pinned operator with a management bearer can open Background job controls or GET and POST `/admin/api/v1/worker-control`. Submit the displayed name, revision, generation, action and a fresh 32-byte hex operation ID. Each accepted process-local transition consumes the revision under the scheduler lock. Read back after an uncertain response. Only reports, scheduled backups and host archiving offer pause, resume and run. Pausing affects future runs. Manual runs need an idle worker outside its 15-second cooldown and failure backoff. Failure delays automatic retries by two and then four intervals. Resume respects outstanding backoff. Restart restores configured schedules and invalidates every old revision.

## Review cases

- A late callback remains the sole running invocation. After its deadline the view shows stuck until it exits. Timeout records failure and retains the prior successful timestamp. File sync may outlive cancellation. Shutdown waits for callbacks before closing the report directory, history readers and archives.
- Heavy manual-eligible jobs share one slot. Waiting for it consumes the deadline. Overlapping schedules coalesce without catch-up bursts. The monitor and safety workers retain independent slots and cadence.
- On handoff the former generation loses access. Every pass checks authority before and after work. Workflow owners retain their own pre-publication validation and durable claims.
- A fresh heartbeat with an expired queue sample cannot make that sample current. Absent source timestamps mean unknown. Lag measures time since success and overdue measures scheduler delay. A successful recovery scan alone says nothing about a release.
- After a lost owner reply, inspect the original journal. Only the approved record can advance. A new barrier and current ownership are mandatory before dispatch. The existing durable retry delays and five-attempt limit survive restart. Never create a second claim or reclaim the charge based on worker status.
