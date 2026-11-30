# Bounded directory-storage admission (fixture only)

`bounded-dir` is an explicit, opt-in admission policy core. It is deliberately
not registered as a host mode or a provider at runtime. Existing Incus `dir`
installations and the separately qualified native ZFS/quota path are unchanged.

| Control | Semantics |
| --- | --- |
| Disk floor | Filesystem allocatable bytes must cover the floor, all existing host-wide planning charges, and this runner's nonzero estimate. |
| Host ceiling | All charged grants and held runners count, across every attached pool/group; retained, unknown and orphaned work is not free. |
| Freshness | Use the exact enrolled host sequence/backing mount identity and a nonfuture sample, with a nonzero maximum age of at most five minutes. Zero available bytes is real exhaustion, not missing telemetry. |

This deliberately may double-count writes already reflected in the filesystem
sample. That is safer than pretending expected usage is enforced. There is no
hard per-runner disk quota: an individual job or unrelated host writer can
still exhaust the backing filesystem. A dedicated disposable filesystem,
independent project instance limits, alerts/draining, and a hard backend
where tenant isolation is required are separate safeguards.

## Integration and acceptance gates

1. Use a single authorized observer of the actual root pool backing filesystem.
   Establish the pool driver, actual mount, immutable enrolled mount identity,
   host binding, writable observation and allocatable bytes (available blocks
   times block size, checked for overflow). Bind the sample locally on that
   trusted host with a freshness timestamp. Do not use inventory, a generic
   metric, or storage-driver `total - used` as allocatable bytes.
2. Register non-ZFS mode only for explicitly reviewed directory pools. Keep a
   separate estimated disk charge from runtime `InstanceSpec.DiskMiB`, which
   asks Incus to enforce a per-root quota. Do not remove the ZFS owner or quota
   guard, and never silently fall back to directory mode.
3. Read fresh exact observation and sum all canonical counted records inside
   the same durable admission transaction used to issue the new capacity
   charge. Count an issued grant and its consumed reservation only once.
   Recheck exact binding and fresh headroom at the provider's final dispatch
   fence (no double-charge of the same candidate). Neither unit tests nor an
   in-memory mutex provide cross-process exclusivity.
4. Qualification must independently prove concurrent last-slot contention
   across repos/processes, low/stale/unavailable/read-only/mismatched storage
   refusal before a single backend POST, keeper behavior on lost ACK/restart,
   and releasability only after authoritative retirement/absence. A denied
   observation cannot clear any hold; a missing mount is not empty.

Tests cover the policy and a Linux/CGO disposable provider-call adapter. Two
independent SQLite connections contend for one slot; both issue and dispatch
check the held estimate in a BEGIN IMMEDIATE transaction. Dispatch checks the
original repo, exact enrolled mount and renewed headroom, then durably marks
the candidate unknown before calling a recording fake backend. After both
connections close, a new connection still refuses the same create and the
other repo's slot request. This uses a fixture schema, not the production
GARM broker, not an Incus backend, and not the installer. It cannot establish
physical quota, authoritative retirement, release, or live readiness.
