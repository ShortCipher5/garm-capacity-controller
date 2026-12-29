# Private dir storage custodian

This command is absent from existing service units and disabled by default. Its
subcommands take the same owner-only configuration file:

```
capacity-dir-custodian provision PRIVATE_CONFIG
capacity-dir-custodian preflight PRIVATE_CONFIG
capacity-dir-custodian serve PRIVATE_CONFIG
capacity-dir-custodian serve --allow-experimental-dir-platform-custody PRIVATE_CONFIG
```

`provision` writes an immutable enrollment into a new, already-created private
`0700` ext4 journal directory outside the allocation mount. It does not create,
attach, mount or reformat storage. Keep the journal across process restarts.

`preflight` performs read-only checks of the allocation, outer/inner mounts,
loop identity, and optional `platform_enforcement` kernel controls (AppArmor
LSM enforcement, pinned BPF cgroup device filter, mount namespace and
capability bounding-set checks) and prints clear hold reasons without mutating
host state or starting a listener.

`serve` binds a literal loopback HTTPS address by default. A separately
reviewed private peer may explicitly specify an identical canonical RFC1918
IPv4 address and port in `listen` and `commissioned_private_address`; the
server certificate must cover that exact IP. See the
[fixed-media commissioning recipe](../../deploy/guarded-dir/FIXED_MEDIA.md#explicit-private-custody-route).
All modes retain separate pinned owner, reader and storage-anchor TLS roles:

- **Default (without `--allow-experimental-dir-platform-custody`)**: serves
  retained evidence only (`/v1/receipt`, `/v1/recover`, `/v1/checkpoint`). New
  leases and physical retirement stay held.
- **Explicit opt-in (`--allow-experimental-dir-platform-custody`)**: requires
  a configured `platform_enforcement` block matching the `debian13-linux612-apparmor-bpf-cgroup-mntns/v1`
  boundary (`ComputePlatformPolicySHA256` must equal `enrollment.exclusion_policy_sha256`).
  Verifies the live kernel controls before serving, before/after every lease,
  and before every destructive syscall in `WithdrawGuardedDirAllocationWithFence`.

## Privilege boundary

- **Trusted platform**: Linux 6.12 kernel, host PID 1 (`systemd`), and
  root-administered platform commissioning (`capacity-dir-custodian`, AppArmor
  profile loading, `bpffs` device-filter pinning, and the separate retirement
  anchor). Unconfined host root outside this declared platform boundary is
  trusted and out of scope.
- **Excluded non-platform actors**: private `incusd` daemon, container guests,
  native owner, writer, gateway, GARM, writer restore tooling, and confined host
  services.
- **Prevented vectors through retirement**:
  - Competing backing-inode access (including `O_PATH` traversal and
    `open_by_handle_at`) via mode-`0700` custodian backing directory,
    `InaccessiblePaths` tmpfs mask in daemon mount namespace, AppArmor `deny`
    rules on `<backing_directory>/` and `<backing_directory>/**`, and dropped
    `CAP_DAC_READ_SEARCH`.
  - Loop device opens and rebinds via deny-all-block / no-loop-control pinned
    `BPF_PROG_TYPE_CGROUP_DEVICE` filter on the private daemon cgroup, AppArmor
    `deny /dev/loop*` & `deny /dev/loop-control`, and exclusive host-side
    `loop-<index>.lock` reservation bound to boot, allocation, and diskseq.
  - Mount/export changes via non-shared private mount namespace, private
    propagation verification on `source_directory`, and non-detached
    `UMOUNT_NOFOLLOW` + positive `LOOP_CTL_REMOVE` + `F_SETLEASE(F_WRLCK)` +
    `unlinkat` with `nlink == 0`.
