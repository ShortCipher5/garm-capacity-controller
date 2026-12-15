# Automatic fleet observations

These optional producers reuse existing observations. They perform no GitHub or server requests, create no approvals and have no power to start, remove or release a runner. No pilot change is required.

## Writer setup

For a separately approved installation, initialize a private [observation archive](fleet-observations.md) with the active writer lineage. Review retention and the full fleet reader audience before enabling capture. The archive has an independent historical lifetime. Removing a workflow from capture stops new collection after reconfiguration. It does not erase an approved historical record.

Set `fleet_dashboard.observations_directory` to that archive. Add this example member under `fleet_dashboard`, substituting only approved numeric GitHub identities.

```json
{
  "capture_observations": {
    "host_os": true,
    "workflows": [
      {"repository_id": 10, "workflow_id": 20},
      {"repository_id": 11, "workflow_id": 21}
    ]
  }
}
```

Either source can run alone. Up to 64 distinct repository and workflow pairs may be selected. Workflow capture requires the guarded DIR fleet history reader and its existing approved enrollment. It cannot be enabled on the scoped usage path. The controller checks the exact source, workflow lease and active writer before committing. The dashboard keeps a physically read-only archive connection. The producer owns a separate writable connection.

The [writer producer](../cmd/capacity-tier1-writer/fleet_capture_linux.go) runs after existing authorized history polls. It reconciles up to 64 recent original assignments per matching workflow under a three-second collection deadline. A later poll can supply completion and independently verified release. Each transaction accepts up to 256 events. A repeated event keeps its first observation time. Changed content at the same identity conflicts. Source windows, missing leases, quota eviction and interruptions can leave gaps. Check the writer log for incomplete capture. A workflow with no current positive lease cannot supply additional history.

| Observation | How to interpret it |
| --- | --- |
| `queue_observed`, `queued`, `cancelled` | The GitHub observer can see a queued job and a confirmed cancellation, including a job that never started. The normal list endpoint cannot establish exact arrival. Only an explicit transition yields `queued`. A workflow sighting alone cannot prove eligibility for this fleet. |
| `reserved`, `placement` | The first requires one original lane reservation matching repository, workflow definition and job. The second is the original allocation binding. A runner receiving another job cannot transfer the original demand's reservation time to that job. |
| `create_authorized`, `start_authorized`, `delete_authorized` | Writer permission only. Never substitute these for machine, process or deletion events. |
| `created_observed`, `started_observed`, `registration_observed`, `assignment_observed`, `delete_observed` | Times the corresponding observations were made or recorded. In particular a stock registration sighting does not establish when GitHub registration became effective. |
| `execution_started`, `completed` | Exact GitHub assignment and completion on the original runner. The archive preserves numeric repository, definition, run, attempt, job and runner IDs, original request, pool, host, group and known original profile revision. |
| `process_retired`, `released` | Verified retained process termination and independently matched original absence and capacity release receipt. An absent row cannot supply either. |

Read **Job archive** for one exact job. Compare queue sightings to execution, then creation and registration sightings to the assignment. A long execution with short setup merits workflow review. A late first registration observation with short execution warrants checking runner startup and observer freshness. Never add overlapping intervals to compute total elapsed time. A missing or reversed pair has no measured duration.

Counter points are projected only for a completed, validated single-incarnation allocation window. CPU seconds are cumulative. Millicores are successive interval averages. RAM and used disk are sampled bytes. OOM kills and throttle nanoseconds are counters where available. Sample timestamps are read completions. The allocation includes runner overhead. Samples do not establish a process-only peak. Acquisition brackets, missing edges and short spikes limit sizing confidence. No revision, logical job, matrix leg, guest readiness, exact registration instant or availability time is reconstructed from current policy.

The additional `dir-writer-io` stream records cumulative `disk_read_bytes` and `disk_write_bytes` from the original payload cgroup and its independently verified block device. Count differences between eligible readings for the same runner, request and job only. A zero reading is meaningful. Missing I/O observations are not zeroes. Disk occupancy remains a separate gauge. Each timestamp may have an I/O record and an allocation record. They represent one observation of different quantities. The separate event IDs preserve the original CPU and memory observations when replaying a retained window after upgrade. No network traffic is inferred from a shared interface.

## Signed host history and runner storage

With `host_os` enabled and a separately configured signed host roster, the worker checks validated fleet history on startup and every minute. The default lookback is three minutes. To cover longer archive interruptions, set `host_replay_minutes` inside `capture_observations` to 3–60 with `host_os` enabled. Zero selects the default. Review the full window before enabling it because the first pass can include earlier readings.

Each host gets its own transaction. A failed read or conflicting sample flags the pass as incomplete and other hosts can still report within the shared five-second deadline. Replay selects by fleet observation time, keeps the original OS measurement time and skips bindings from an earlier enrollment. Repeated retained samples do not refresh their timestamps. A longer window increases local reads and archive work. Replay cannot reconstruct measurements missed while the source itself was down.

Host binding sequence separates reused server aliases. `sample.cpu_busy_bp`, `memory_stall_bp` and `io_stall_bp` use basis points. Memory totals and available memory use bytes. `storage_scope=root` carries only the signed OS root readings. Clock-ahead samples are skipped. A missing roster, unknown signal or failed read supplies no gauge. Swap remains unavailable. Root disk throughput is observed over the signed short sampling window. Never multiply that rate by an unobserved minute to report total bytes.

With the approved signed helper's `GARM_HOST_METRICS_COUNTERS=1`, the archive retains these optional companion streams per host binding.

| Source prefix | Evidence | Coverage |
| --- | --- | --- |
| `signed-os-cpu-` | Boot digest, online CPU count, executing and total ticks, optional host uptime | Use adjacent readings from the same binding and boot. Executing excludes idle, I/O wait and stolen time. Counter and clock discontinuities break coverage. |
| `signed-os-managed-` | Runner boundary average mCPU and its own interval start and end | Includes capsule overhead. The host feed can sample only one governor report per minute. Two successive 30-second reports may be separated by unmeasured activity. Never assign this whole total to a job. |
| `signed-os-root-` | Free root inodes if available, paired read and write bytes per second when the root device is measurable | Independent of guest device counters. Throughput may be present even without the additional CPU counters. |

The physical total includes unrelated processes and controller overhead. The remainder after subtracting matched job intervals is unattributed. Runner-only observations with different coverage cannot establish the composition of that remainder. Each host minute can occupy up to four archive events. The maximum 60-minute replay includes both endpoints, up to 244 events per host. Account for these streams and up to two events per job counter point when sizing retention. Existing maximum-event and age limits still apply.

A gateway already approved to use the reviewed runner disk coordinator may separately set `remote_runner_disk.archive` to an object containing `directory` and `lineage`. Use a private preinitialized archive. The [gateway capture](../cmd/capacity-gateway/disk_archive_linux.go) samples verified cached readings on startup and every 15 seconds while review and sample deadlines remain current. It records runner bytes and inodes with `storage_scope=runner` and a source digest scoped to host, boot and ext4 device. Select one route per device. Duplicate routes to the same device fail review. An archive conflict preserves the earlier reading and reports incomplete capture while other reviewed devices can still report within the two-second pass. Expired cache entries cannot be replayed. Never sum root and runner capacity. No mount custody, new probe, active writer gateway mode or ZFS qualification is enabled by archive capture.

Do not share files across isolated roles. Separate archives require separately authorized evidence transfer for joint review. The existing sender's mount custody requirements still apply. A rise in used filesystem space without independent instance, scratch, image or cache accounting remains unattributed. No file deletion is authorized.

## Monitor continuity and rollback

The writer journal remembers accepted and unknown native operations through restart. An operation lacking a terminal observation after 15 minutes is flagged. A newer success is required for recovery from a burst of failures once the rolling count has fallen. Quiet polls, acknowledgement and replay cannot prove recovery. Up to 256 unresolved claims are tracked privately. Overflow raises a persistent coverage warning requiring independent investigation. Incident queries retain the lifecycle window and restrict high-frequency samples to relevant storage and temporary-space readings in the latest 15 minutes. A gap or a stale feed can leave an earlier alert unresolved.

Use the [existing snapshot and verification procedure](fleet-observations.md#read-and-maintain) before an approved upgrade. There is no new ledger schema or automatic migration. Older archive readers can reject new event kinds. Preserve the archive separately and remove the capture and archive settings before rolling back an older reader. Never reactivate a recovery copy.

## Isolated evidence

* `TestFleetCaptureMinuteReplayToAccounting` replays both endpoints of an hour twice, adds original job samples, reopens the archive and reconciles 7,200 physical CPU seconds with 10 matched job CPU seconds. The independent managed stream covers 1,800 seconds of that hour. The test makes no extrapolation across missing intervals.
* `TestFleetCaptureDedicatedIOUpgradeAndReplay` checks repeat delivery after adding I/O evidence. `TestFleetCaptureSignedHostClocksAndScopes` rejects mixed attribution, future readings, changed boots and unsafe counters.
* `TestFleetCaptureOriginalLifecycle` reopens SQLite after each delivery, repeats unchanged input, receives counters and completion later, then receives exactly one release. `TestCaptureExpiryLeaseConflictAndMonitorProjection` checks revocation immediately before commit, changed event rejection and the monitor projection.
* `TestFleetCaptureDelayedHostReplay` reopens SQLite, extends the default lookback to 15 minutes and checks the inclusive boundary, repeated delivery, a previous binding and a failed sibling host.
* `TestFleetCaptureHostScopeAndClocks` keeps zero free bytes distinct from absence and rejects a future clock. `TestDiskArchiveVerifiedCacheAndAliases` checks shared-device rejection, replay, expiry, zero free inodes and continued capture after a conflict on a separate device.
* `TestIncidentAcceptedAndMissingTerminalAcrossRestart` reopens the journal on every observation. Failures at T and T+1s precede acceptance at T+2s. At T+40m the repeated stale row supplies no recovery. At T+41m a matching successful terminal receipt resolves the missing evidence. The fixture expects zero false recoveries.

These checks use disposable fixtures. No deployed source, mount, credentials or workflow was tested.
