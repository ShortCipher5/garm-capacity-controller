# Optional runner CPU service · #1031

This is an experimental, disabled host-local controller. No pilot, gateway or stock GARM service installs it. A management policy cannot authorize a host mutation.

## Supported boundary

A host custodian must independently establish **exclusive** placement of all intended runner services below the top-level cgroup v2 `/sys/fs/cgroup/garmrunners.slice`. The slice must have no direct processes. Each immediate child must be a stable, root-owned `garm-runner-<name>.service` pinned by inode. Names accept lowercase alphanumerics and interior hyphens. Pin the slice inode, child map and boot digest. No other service or operator may write this quota or attach processes. A name alone cannot prove ownership. Verify descendants, including the actual guest tasks, with independent host evidence before enabling. The host controller itself runs outside the slice.

The parent must have a finite `cpu.max` at the reviewed ceiling, a 100000 µs period, zero `cpu.max.burst` and readable `usage_usec` and `throttled_usec`. The inventory helper needs read access to the quota files and public readback. Nested fixed child limits must remain intact. Use only a hierarchy for which the parent controller owns quota changes. A host-wide Incus daemon, an agent that launches guests outside this hierarchy, a shared slice, unstable service identities, conflicting resource managers, a read-only mount or a missing CPU controller are unsupported. Existing native boundary exact-limit checks remain mandatory.

## Installation contract for an independently approved rehearsal

1. Review existing jobs, drain before changing service hierarchy and verify eligibility separately. This software never moves processes or creates cgroups. Preserve a recovery copy and the configured limit. Build `go build ./cmd/capacity-runner-cpu` for Linux. Review [the unit](capacity-runner-cpu.service) and its executable path with the host owner. The example unit defaults to disabled.
2. Use the signed inventory producer described in [the handbook](../../docs/operator-handbook.md#shared-servers-and-cpu-allowances--1031). Upgrade readers before enabling new evidence. Configure counter capture on the inventory helper separately. Keep boot and service enrollment evidence independent of the UI. The boot digest is lowercase SHA-256 of the trimmed kernel boot ID.
3. Prepare a reviewed local policy at `/etc/garm-capacity/runner-cpu.json`. The directory and file must be root owned without group or other writes. Use a regular file. The following values are synthetic and cannot qualify a host. The inner policy must match the effective policy reviewed in the application, including optional fields and window order.

```json
{
  "boot_sha256": "REPLACE_WITH_VERIFIED_BOOT_DIGEST",
  "boundary_inode": 1234,
  "service_inodes": {"garm-runner-example.service": 1235},
  "minimum_millis": 100,
  "ceiling_millis": 11000,
  "restore_step_millis": 500,
  "reserved_millis": 1000,
  "policy": {
    "mode": "enforce",
    "accounting": "executing",
    "instant_bp": 10000,
    "preferred_bp": 8000,
    "burst_seconds": 60,
    "warning_bp": 8500,
    "reserve_bp": 500,
    "recovery_bp": 8500,
    "stabilize_seconds": 120,
    "heavy_cpu_millis": 3000,
    "heavy_max": 2,
    "windows": [{"minutes": 180, "limit_bp": 5000}]
  }
}
```

4. Only after host approval set `GARM_RUNNER_CPU_ENABLED=1` in the service environment. The root service takes an exclusive lock on its root-owned state directory and observes every 30 seconds. **The first incomplete window restricts the slice to its minimum**, including already running jobs. Plan the warm-up before admitting work. An explicit, nonzero minimum keeps jobs progressing. This can exceed the remaining allowance when unrelated load alone exhausts it.
5. Require current readback in the management application. A quota write records intent, checks the pinned boundary and previous limit again, writes only the parent CPU bandwidth quota, reopens the controls and verifies the setting. The signed inventory process separately compares the reported quota and boundary with kernel readback. Enforcement mode holds new claims on missing, mismatched or stale readback or a protective floor. The report is sampled evidence, not continuous proof that each job was throttled.

## Operation and recovery

The controller subtracts measured aggregate runner usage from host accounted load. The remainder is an estimate that includes non-runner activity, sampling differences and any wait or steal selected by the accounting definition. Each window contributes a sustainable rate and bounded credit for a burst. The controller uses the lowest applicable target, reserves operating capacity, reduces immediately and raises by at most the approved step per normal interval. It cannot control other workloads or promise provider compliance.

Preserve `/var/lib/garm-runner-cpu/history.json` separately from the writer ledger. It contains bounded raw counters and the most recent durable intent. Policy edits re-evaluate existing samples. A restart accepts the previous value or its recorded pending value. A third value, unexpected membership or authorization change stops the process. A missing measurement cannot increase the limit. A stopped process leaves the last quota in place. Confirm the actual setting and pause new work before investigating. A boot or service recreation requires fresh ownership evidence and re-pinning. Retain the prior journal as evidence during independent recommissioning. Do not edit it to clear a hold.

For withdrawal pause admission, drain or account for every existing job, stop the service, verify ownership again and have the host owner restore the reviewed parent setting. Switching an application mode does not restore the kernel quota. Disable new configuration before downgrading strict readers. No database migration is introduced by the service.

## Installed verification still required

On a separately authorized disposable host establish a baseline under the approved ceiling. With bounded CPU-bound tasks in distinct pinned runner services, compare parent and child counters, quota readback, throughput and throttled time before and after restriction. Confirm a separate workload outside the slice is untouched. Check lost response, restart, drift refusal, expiration and gradual recovery. Record exact membership and time windows. No kernel-write qualification is claimed from the synthetic tests.
