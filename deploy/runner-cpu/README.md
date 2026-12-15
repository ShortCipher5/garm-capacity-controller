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

## Alternative for guarded DIR capsules

A stock GARM pool selects a repository-specific runner. The writer reserves the original allocation and the private Incus daemon creates its container inside a commissioned nspawn capsule. Limiting the writer or its launcher leaves the workflow outside that limit. This mode instead uses the stable device-fenced slice selected by each capsule's `daemon_slice`. Review [the guardian prerequisites](../guarded-dir/INSTALL_HANDOFF.md) first.

1. Pause new work and drain before changing enrollment. Keep the host CPU service outside the managed slices. Require exclusive root-controlled top-level cgroup v2 slices with finite bandwidth and zero burst as above. Each must be empty or contain just its original machine scope. Reject other workloads, unpinned slices and conflicting quota managers. Verify control delegation down to the Incus container.
2. In the host approval above omit `service_inodes` and substitute these **illustrative** fields. Use the actual boot digest, kernel inodes and pool UUIDs. Sort slices by name and each pool list by ID. The encoded list is limited to 1536 bytes for signed inventory. Pin the first slice as the boundary.

```json
{
  "boundary_inode": 111,
  "dir_slices": [
    {"name":"garmdira.slice","inode":111,"pools":["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"]},
    {"name":"garmdirb.slice","inode":112,"pools":["bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"]}
  ]
}
```

3. Split the initial ceiling in mCPU equally, with one extra mCPU for each leading slice until the remainder is exhausted. Each slice gets at least 10 mCPU at the floor. Set each initial `cpu.max` to its share times 100 over a 100000 µs period. Review [the example unit override](dir-slices.conf.example) against the exact paths. Keep activation separate. The aggregate includes capsule overhead. An empty lane's share can go unused.
4. Upgrade readers first. Enroll matching reviewed native DIR pool policies on writer and owner. Set `require_dir_quota: true` for mandatory coverage and optionally `guest_cpu_millis: 750` for an individual hard ceiling. Use a multiple of 10 up to the CPU reservation. This changes the policy digest. Renew its bindings before admitting new jobs. The example compiles to Incus `limits.cpu.allowance=75ms/100ms`. Check the retained guest PID under the exact machine scope and `guests/<runner>/payload`, and verify the parent guest's kernel quota, memory, swap, process count and CPU set. A configured allowance alone proves nothing about a running job.
5. After explicit approval, apply the service activation and signed inventory steps above. Verify every permitted pool and review the effective enforcement policy before enabling scheduling. Loss of quota evidence blocks new protected work. Keep retirement and reconciliation available. Preserve the journal. On interruption, only recorded old or intended shares can be reconciled to the lower total. A different value, changed pins during a pending write or new boot requires custodian review. After reboot obtain new boot and inode evidence and allow the accounting window to refill.

For installed acceptance capture actual busy guest CPU deltas, each ancestor's readback and throttling, and an independent unrelated workload baseline across two pools. Repeat across guest replacement, service restart and a rolling hold. Confirm unchanged unrelated quotas, stepwise recovery and retirement under missing readback. Host activity outside these slices can exceed a provider limit. Storage uses the existing bounded DIR backing and inode headroom checks. There is no dynamic per-job inode throttle. These controls do not qualify ZFS or arbitrary host-wide Incus deployments.

## Optional demand-aware distribution

Keep all weights omitted for the legacy equal split. For approved borrowing, specify an integer `weight` from 1 to 1000 on **every** entry of the existing host approval's `dir_slices` list. For example, use 3 for a heavy lane and 1 for a small lane. Review this mapping with the host owner. A lane may cover several pools. For separate repository entitlements use exclusive pool-to-slice mappings. Weights here govern bandwidth on already running capsules. The broker's repository weights govern future awards. Neither role may change the other's approval.

The existing host governor chooses the total from all pressure windows, headroom and estimated unrelated demand. It divides the protected minimum equally. Each normal sample redistributes the remainder by weight. An unthrottled lane using less than 70% of its prior allowance can lend bandwidth above 125% of observed demand plus 10 mCPU. Competing lanes retain their floors and individual guest limits. A transfer ignores small reductions below 2% and moves at most the configured restoration step from lenders per normal sample. Urgent host reductions take precedence. The first sample, a gap or a counter reset can force a protective floor. Do not infer repository use from a shared ancestor counter.

The journal saves the complete old and intended vectors before any write. All reductions must read back correctly before increases start. After interruption only either recorded value on each original pin is accepted. The service returns to the lower value per slice and resamples. Replacing a pin or encountering a third value requires independent reconciliation. Never discard host history to change weights. [Disposable qualification](QUALIFY.md) covers measurement and rollback.
