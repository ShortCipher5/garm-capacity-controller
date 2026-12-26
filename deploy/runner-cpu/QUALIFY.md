# Disposable DIR bandwidth qualification

Use only after explicit site approval on an isolated host with two independently commissioned DIR capsule slices. Keep the pilot separate. No script here deploys software or dispatches jobs.

### Local preparation

From the repository root on Linux with CGO and the pinned Go toolchain, run the focused exercises and build the read-only observer.

```sh
go test -count=1 -v ./internal/runnercpu ./internal/tier1writer ./deploy/runner-cpu/observe -run '^(TestDisposableCapture|TestWeightedBorrowAndRecovery|TestWeightedJournalAndReset|TestTransferRequiresPositiveReductionAndExactRecovery|TestThreeLaneLenderDoesNotBiasPeer|TestRunnerFleetRecovery|TestCapsuleStandingTurnover)$'
build_dir=$(mktemp -d)
go build -trimpath -o "$build_dir/dir-cpu-observe" ./deploy/runner-cpu/observe
```

The tests exercise the writer with disposable storage and separately exercise production scheduling and the governor against synthetic counters. They cannot attest to kernel placement or throughput.

### Separately authorized host observation

1. Follow [guarded DIR enrollment](README.md#alternative-for-guarded-dir-capsules). Record the reviewed binary identities, deployment policy digest, boot and pins, expected quotas, pool assignments and ownership. Require two independent test workloads and a baseline for unrelated activity. Use real workflow process IDs in the host PID namespace, matched to the original job, runner and instance by the independent operator. Do not use launcher PIDs.
2. The host owner can collect the following snapshot with read access to cgroup v2, the service report and the two process records. Set `approved_observer` to the independently verified local binary path. The four workload variables are local approved evidence. Guest quotas are integer mCPU. Do not use this observer for a guest without a configured fixed ceiling.

```sh
"$approved_observer" --approved-disposable "${PID_A},${GUEST_A_MCPU}" "${PID_B},${GUEST_B_MCPU}"
```

3. Collect samples before and after a stable interval of at least 30 seconds for each load pattern. The observer checks process liveness, distinct covered slices, boot, quota readback and guest paths. A missing or changing report blocks the sample. Keep the signed host inventory separately. These local counter extracts are unsigned. They confer no authority.
4. Match boot, policy, slice and guest inodes before comparing deltas. Divide the change in UsageUS by elapsed milliseconds for measured mCPU. Compare throttled time, actual throughput and parent and guest limits. Split intervals at quota changes. A quota readback alone cannot prove busy-work enforcement. Repeat with A busy and B quiet, then reverse, then run both busy. Verify minimum progress, clean reduction before increases, aggregate bounds and unchanged unrelated quotas. Verify total accounted load and recovery across the rolling window.
5. Exercise a service interruption, changed readback, guest replacement and reboot under separate authorization. Preserve the journal and any active charges. Require fresh host approval on a changed boot. Verify independent physical retirement before any release. Missing identity, throttle or timing evidence remains unresolved.

### Upgrade and rollback

Pause new work before changing ownership, native policy or boundary layout. Use consistent SQLite snapshots plus separate protected owner and CPU journals. No database schema migration is introduced by this increment. Upgrade readers and writer before producers, then the host service and web assets. Check the signed envelope against the existing size limit. Restart the service after reviewed changes. Old readers may reject new fields.

To remove borrowing, return to unweighted approval under the new service, confirm the equal split and absence of pending writes. Drain before removing runtime control. Stop the actuator, restore the approved ceiling through the custodian and verify it independently. Keep the new service for reading the expanded journal. An older strict decoder needs its own compatible recovery history and fresh reconciliation. Never replay a stale journal, reset the allowance or downgrade a writer over newer unresolved obligations.
