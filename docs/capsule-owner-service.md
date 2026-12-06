# Installed Tier 1 capsule owner service

The guarded owner uses the separate `garm-capacity-native-domain.service`.
It is off by default. The legacy unit in `deploy/native-domain` is for the
unconfined bare-domain command.

```sh
capacity-native-domain --capsule-config=/private/capsule.json --check-capsule-config
capacity-native-domain --capsule-config=/private/capsule.json --render-bounded-unit
```

The first command checks local configuration files and TLS roles. The second
renders the unit for review and includes the explicit
`--allow-experimental-capsule-owner` startup flag. Both are read-only. Neither
installs the service or enrolls an owner. Do not combine them with the startup
flag or the legacy configuration flags.

The installed sequence validates the local host and prerequisites, checks
the dedicated pool and finite service, creates the fresh artifact root, mounts
the reviewed runtime read-only, and installs the parent and guest device
boundaries. It launches the paused capsule, creates and delegates fresh ZFS
storage, and admits the explicitly bounded egress. It provisions the fixed
Incus bridge and pool, seals storage budgets, and imports the approved local
runner images before opening the native owner mTLS listener. The listener
requires current confinement and publishes the exact generation for
independent enrollment.

## Activation inputs

- `host_identity_sha256` is the SHA-256 of the enrolled, lowercase
  32-character Linux machine ID without the trailing newline.
  `expected_zpool_guid` is the decimal GUID of the dedicated ZFS pool.
  `artifacts.ParentDataset` and `storage.RootDataset` must belong to that pool.
  Their separate dataset GUIDs remain required.
- `runtime_manifest` is the root-controlled canonical native runtime manifest.
  `runtime_manifest_sha256` is its independently approved digest, separate
  from the raw ext4 image digest. The reviewed image contains the pinned
  stage, Incus, patched liblxc, ZFS, quota reader and their working dependencies.
- `runner_images` maps each fixed policy image fingerprint to its approved
  absolute local unified Incus container archive. Supply the exact set of
  policy fingerprints. The owner hashes each local archive and checks the
  exact private Incus image operation and readback before serving runner writes.
- `control.retirement_enrollment` is the absolute path to the root-private
  independent custody enrollment. It is verified against the live owner epoch
  and scope and a fresh authenticated retained head. A prepared configuration
  can name the intended file before enrollment. An absent or stale file holds
  all runner writes. The writer and gateway also require fresh custody.
- Supply the existing fixed v5 policy, resource and storage budgets, tool
  pins, TLS identities, egress plan and independent service configuration.
  Leave `control.policy.domain_id`, `egress_digest` and per-pool `zfs_dataset`
  blank. Those identities come from the actual capsule birth.

## Startup and held-slot diagnosis

| State | Operator action |
| --- | --- |
| Disabled by configuration | Keep the owner, active writer and active gateway opt-ins absent until the candidate is authorized. |
| Refused before birth (exit 78 or 79) | Use `systemctl show --property=ExecMainStatus garm-capacity-native-domain.service`. For 78, verify the private configuration, host, runtime and TLS inputs. For 79, verify the independent systemd unit, kernel prerequisites and enrolled ZFS pool. |
| Startup incomplete (exit 80 or 81) | Retain the original birth journals. For 80, inspect the original capsule construction. For 81, verify its sealed startup authority and generation records. |
| Listener lost (exit 82) | Pause grants and inspect the original owner boundary and held operations. |
| Awaiting independent enrollment | Compare the authenticated owner generation and scope with the independent authority and approve only the exact fresh enrolled generation. |
| Uncertain original operation | Pause grants and use the authenticated original-operation readback. Preserve the original allocation, custody records and charge. |
| Awaiting physical reclamation | Recheck the original kernel process/cgroup and enrolled ZFS dataset using the guarded proof path. Preserve the charge when either proof is unavailable. |

Pause grant issuance and drain running jobs with the approved GARM
procedure. Fence the writer and stop the enrolled owner. Confirm the owner
listener and original capsule processes have stopped before an administrator
changes native resources. Keep owner journals, independent custody and charged
allocations. Stopping the owner unit can terminate the capsule and affect
running jobs. A stop, missing name or daemon failure cannot authorize
capacity release. See [the confinement design](native-isolation-construction.md)
and [the writer guide](tier1-production-writer.md).

## Mandatory resource configuration

`partition` supplies finite bootstrap, daemon, monitor and guest CPU, memory and task
budgets. The shared kernel-side validator checks their total against the parent
capsule limits before birth. The composer uses `StartWithArtifacts` to retain
the actual artifact root and place the launcher in its birth cgroup.

`storage_budgets` supplies a positive runtime budget plus every fixed stock
category, including deleted categories. The shared ZFS validator rejects missing,
unknown, unlimited and overflowing totals. Actual sealing runs after native
resource bootstrap and before the claim client or execution listener. The runtime
budget covers metadata, logs and temporary files together; it is not a separate
log-file quota.

`control.pool_reader` supplies a separately pinned root-owned zpool executable
and helper. It is mandatory in both capsule and legacy owner constructors; there
is no nil/optional accounting path. Physical release requires the original
operation and the authenticated process/cgroup and ZFS disappearance proofs.

Bootstrap charges remain permanently bounded after stage self-placement; moving the task does not move historical memory charges. Policy v5 emits only fixed LXC sibling paths. This construction remains guarded and is not live-kernel qualification.

Policy v5 fixes `raw.lxc` to relative=0, container `guests/<name>`, inner
`payload`, monitor `monitors/<name>`, and monitor pivot `monitors`. Names
must pass the existing separator/newline-free instance-name validator. The five
keys are registered in pinned LXC v6.0.4 `src/lxc/confile.c` and are not among
Incus v6.0.4 `internal/server/instance/instance_utils.go` raw-config exclusions.
This source compatibility is not proof of live namespace placement or security
qualification of the pinned runtime artifact. Existing v2/v3/v4 compilation does
not acquire these paths; capsule construction now requires v5.

## Required shared host artifact root

`artifacts` supplies a finite host-only ZFS quota, pinned ZFS executable/helper,
parent dataset/GUID, and the original reviewed image path/hash. Its tool pins must
match `storage`; its image hash must match `launch.ImageSHA256`. The external
image is an input copy, not claimed to be bounded by the new quota.

External `launch.Image`, `launch.Registry`, `launch.StateParent`,
`storage.Registry`, `network_tools.Registry` and `device_registry` must be blank.
The service calls the actual fresh `CreateHostArtifactRoot`, checks its opaque
`Paths`, and fills all six exclusively from that result. `StartWithArtifacts`
retains the same capability and independently derives its image/ID/state paths.
There is no arbitrary registry fallback, old-root adoption, automatic retry or
cleanup after partial setup. The fixed permanent host setup latch must already
exist with the required root ownership/mode. TLS/config originals, executables,
bpffs objects and the latch remain explicit host system reserve.

After potentially lengthy image copying, the service refreshes the exact same
manager namespace/root observation before device or capsule birth. It keeps the
artifact root alive through the TLS service lifetime; descriptor closure never
unmounts, destroys or releases its quota.
