# Host memory and I/O pressure: operator runbook

## What the observer does today

The authenticated observer can display fresh readings if an authorized source is wired. The startup seam does not configure sources by default ([#725](https://github.com/ShortCipher5/garm-capacity-controller/pull/725)); it is passive and does not change placement. The standalone view hides unavailable or expired values ([#712](https://github.com/ShortCipher5/garm-capacity-controller/pull/712)). Sizing advice ([#235](https://github.com/ShortCipher5/garm-capacity-controller/pull/235)) is not proof of a scheduler hold. Check the deployed version, enabled source and scheduler state separately.

## During an incident

1. Record the host, observation time (UTC), sample age and whether the host has rebooted. If current readings are missing, stale or unreachable, record **unknown**. Do not treat this as zero pressure or proof of recovery.
2. Compare available memory, unreclaimable kernel slab, swap usage **and activity**, and memory/I/O PSI. PSI full means all non-idle tasks were stalled together for that fraction of the reported window. High swap occupancy alone does not prove active swapping. Free disk space and free runner slots do not rule out I/O or memory stalls.
3. Compare the UTC window with runner activity and CI timings. Capture the last healthy and first bad readings, and preserve pre-restart diagnostics through the existing approved process. High kernel slab is evidence, not attribution to a runner, workload or storage driver.
4. Verify whether placement is actually held, rather than relying on advisory wording. If authorized, use the existing operator procedure to pause new admissions while leaving active jobs running. Escalate restart decisions separately; this observer does not restart hosts.
5. Before lifting a hold, confirm sustained recovery on fresh samples and verify the scheduler state. A new boot invalidates old counter baselines; do not treat a reset or an unreadable metric as improvement. Keep earlier observations labeled as historical.

## Offline acceptance for a future integrated operator view

Use synthetic fixtures modeled on the Netcup incident, not the live host. These values are examples, not policy thresholds. The following checks describe the desired behavior, not functionality this document ships.

| Replay input | Expected operator interpretation |
| --- | --- |
| Same boot; about 0.2 GiB available of 7.75 GiB, 5.94 GiB unreclaimable slab, 3 GiB swap with activity, memory full PSI ~74%, I/O full ~75%; inventory still has headroom | Show severe stalls and high kernel memory without implying cause. Keep host health separate from free slots and disk space. |
| One metric missing, while other metrics are fresh and valid | Show the missing metric as unavailable and preserve the independently valid readings. A measured zero is distinct from an unknown value. |
| Source unreachable, last good reading expired or late result from old boot | Current status is unknown. Any last-known-good reading is visibly historical; loss of telemetry must not clear an existing hold. |
| New boot; ~6 GiB available, ~153 MiB unreclaimable slab, no swap and near-zero full PSI | Show improved readings with the new boot; reset counter baselines. No automatic recovery decision from a single sample. |
| Placement advice says pause, but the scheduler still reports accepting new work | Distinguish the advice from actual placement status. Do not claim protection or interrupt running jobs. |

A reviewer should be able to reconstruct which host was affected, when the evidence became stale, when it recovered, and whether admission changed. No threshold, retention policy, or write authority is defined here.
