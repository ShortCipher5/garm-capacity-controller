# Tier 2 imported ZFS topology: stock no-load evidence boundary

This is a design and blocking-evidence record, not a commissioned collector.
It does not change the existing
[passive storage inspector](tier2-storage-inspect.md), its root-owned executable
or receipt, or the signed storage witness admission. Keep the passive
inspector at `Imported: unavailable` and `Importables: not_observed`.
Stock directory-backed onboarding does not depend on this work.

## Source review: OpenZFS zfs-2.2.6

* [ZFS ioctl implementation](https://github.com/openzfs/zfs/blob/zfs-2.2.6/module/zfs/zfs_ioctl.c#L1580)
  routes `POOL_CONFIGS` to `spa_all_configs` and `POOL_STATS` to
  `spa_get_stats`. In
  [spa_config.c](https://github.com/openzfs/zfs/blob/zfs-2.2.6/module/zfs/spa_config.c#L371)
  `spa_all_configs` copies every visible namespace entry's cached
  `spa_config` under the namespace and property locks: it does not require an
  initialized/imported pool. The same file's `spa_config_load` creates
  namespace entries from the cachefile without loading those pools.
  A config GUID is therefore not evidence of current import and the
  namespace generation alone is not a dataset incarnation or ownership lock.
* [OBJSET_STATS](https://github.com/openzfs/zfs/blob/zfs-2.2.6/module/zfs/zfs_ioctl.c#L2121)
  calls [dmu_objset_hold](https://github.com/openzfs/zfs/blob/zfs-2.2.6/module/zfs/dmu_objset.c#L739)
  and [dsl_pool_hold](https://github.com/openzfs/zfs/blob/zfs-2.2.6/module/zfs/dsl_pool.c#L1390),
  which calls `spa_open`. In
  [spa_open_common](https://github.com/openzfs/zfs/blob/zfs-2.2.6/module/zfs/spa.c#L5650),
  an uninitialized namespace entry can activate and load: this path can open
  backing vdevs, write the cachefile on some failures, and create zvol minors
  on first open. `POOL_STATS` likewise reaches `spa_open_common` via
  `spa_get_stats`. Merely using the ZFS character device directly instead of
  stock CLI/libzfs, or opening its character-device fd read-only, does not
  change these kernel paths. A userspace precheck for active state cannot
  fence an intervening replacement/export/cache transition.
* Passive [dataset kstats](https://github.com/openzfs/zfs/blob/zfs-2.2.6/module/zfs/dataset_kstats.c#L94)
  can observe some currently instantiated objsets and report a dataset name
  and counters. The `objset-0x...` suffix is built from `dmu_objset_id`, not
  `dds_guid`; omitted kstats are explicitly possible. A ZFS mount source
  can also corroborate a mounted name, not the persistent GUID or complete
  inventory. The [OpenZFS DMU contract](https://github.com/openzfs/zfs/blob/zfs-2.2.6/include/sys/dmu.h)
  distinguishes the collision-adjustable 56-bit filesystem ID from the
  immutable 64-bit dataset GUID; do not substitute statfs, an object number,
  a mount ID, a kernel address, or a hash of a name for a GUID.

These findings reject these specific stock paths for the exact combined
imported-pool and dataset contract. They are not a proof about every future
vendor module. Mounted names, cached configs and kstats can be useful for
independent diagnostics but cannot attest the required physical pair, an
empty imported set, an unmounted dataset's absence, or importable devices.
No scan or forced activation is an acceptable fallback.

## Safe interface to commission, if needed

A separate reviewed kernel/provider source must supply **a point-in-time,
positive, no-load identity read**, not a command sequence. An OpenZFS kernel
implementation would need to pin the exact active pool under its own
namespace lifetime lock without opening inactive pools by name, then obtain
the exact requested dataset's lifetime/config lock using the pinned pool
object, not another generic name-to-pool open. Hold the relevant
pool+dataset identities through the snapshot, allow only passive identity
and health reads, and refuse unsupported versions, ambiguity, disabled
modules, stale receipts, suspension or synchronization disagreement.
This proposal is not an authorized kernel patch or deployment plan.

A future userspace deployment may connect that independently proven source
to the existing `Tier2StorageWitness` contract only under a **new, separate**
protected default-off profile. Pin exact runtime and kernel/provider
artifact, target host/machine, signing key, and receipt expiry. Recheck the
same local Incus peer, certificate, daemon version and exact unambiguous ZFS
root mapping before and after the identity sample within the fresh
`Tier2StorageChallenge`. To claim one coherent pairing across both systems,
require a matching stable owner/topology generation or an equivalent
custodied binding; repeated matching names alone cannot rule out ABA. Absent
that fence, present both as independent observations. Only sign an exact typed inventory whose
`ObservedUnixMS`, pool and dataset identity are bound to that challenge.
One positive scope is not a complete fleet/pool/dataset enumeration: report
partial if the source only covers that pair, and never mark
`Importables: clear` or infer absence. No result can grant write permission
or Tier 1 scaling qualification.

Prerequisites to enable: independently review the precise active-only kernel
read/code path without stock name-open fallback; then qualify already active
vs cached/uninitialized pools, exact GUID replacement and export races,
Incus rebind, unsupported module, delayed/expired observation, and incomplete
inventory on an explicitly authorized isolated target. If a reviewed source
is unavailable, keep the current passive reporting and use operator-managed
ZFS setup; do not treat operational review alone as signed live evidence.
