# Provider-local exact-job custody producer

`internal/jobcounters` is the installed provider-local producer that the
[completed-job collection](completed-job-usage-collection.md) contract requires
before any live per-job CPU/RAM collection can run. It is the only repository
source that positively proves the original provider allocation, the workload
process epoch and exclusive exact-job assignment for a sampled window. It is
advisory display evidence only: nothing here authorizes sizing, enforcement,
dispatch, teardown or any capacity operation, and no command, scheduler or
startup option registers it for production. The enablement wiring that would
install it in a deployment is deliberately left open.

## Trusted boundary and positive identification

The producer runs inside the trusted provider boundary — the component that
performed the original guarded CREATE and holds the workload cgroup. The
boundary hands `Open` a `Dossier`: the exact enrolled numeric GitHub
source/repository/workflow/run/attempt/job identity, the positive numeric
runner registration, the approved enrollment and exact GARM row, the immutable
Incus daemon/member/project/instance incarnation (volatile UUID, generation,
boot ID, init process start ticks), the original allocation and instance
creation times, the workload init PID and an already-opened workload cgroup v2
directory descriptor.

`Open` does not trust the dossier. It positively confirms, from the host:

- the host boot ID (`/proc/sys/kernel/random/boot_id`) equals the incarnation's
  boot ID — a host reboot voids every retained epoch;
- the init process start ticks (`/proc/<pid>/stat` field 22) equal the
  incarnation's process epoch — PID reuse changes the ticks;
- the held descriptor is a non-root cgroup v2 directory (filesystem magic,
  non-root inode, stable device/inode), and the init PID is a member of its
  `cgroup.procs` — binding the cgroup to the exact workload;
- the runner registration, enrollment and GARM row agree, and the original
  allocation evidence is coherent (creation ≤ start, allocation observed
  within `[creation, now]`).

A name, PID, path, inode, timestamp match or GitHub completion alone is never
accepted. Any inconsistency refuses closed with the exact missing evidence.

## Revocable exclusive lease and bounded sampling

`Open` mints a package-private lease (`custody_linux.go`) binding the exact
job, runner registration, original-allocation identity, enrollment and process
epoch to the held cgroup's device/inode, with a bounded validity window. The
lease is revocable: provenance, lease and epoch are revalidated from local
custody immediately before and after every counter read, and again before
publication. A revocation — epoch drift, cgroup replacement, host reboot, or
the boundary's custody hook reporting a replaced or non-retained original
binding — latches permanently; a revoked producer never serves or publishes
again, even if the same names are later re-enrolled. A new runner under the
same name is a different incarnation and can never reproduce the retained
window's identity.

While the exact job runs, the producer captures bounded samples (at most 120)
of the workload cgroup through the held descriptor:

- **CPU** — `cpu.stat` `usage_usec`, converted to cumulative nanoseconds
  (×1000, overflow-checked). This is a cumulative counter for the incarnation.
- **RAM** — `memory.current`, a point-in-time gauge in bytes. A measured zero
  is kept distinct from an unavailable metric; a missing or unreadable counter
  is omitted, never reported as zero.

Per-job disk is out of scope for this producer: no disk quantity is proven or
released, so every disk fact stays unproven in the qualified matrix.

`Close` joins the retained window to the independently verified exact completed
execution (the same job, runner registration and start/end). Points outside
the exact completed window — straddling the start or end — are never served: a
partial window contributes no samples rather than an estimated total.

## Units, coverage and aggregation

The bounded collector (`internal/cihealthsource`) re-reads the exact GitHub
assignment and GARM registration independently, requires them to match the
producer's retained identity field for field (observation times are not
identity), then reduces the served points with the existing reducer:

- **CPU average** is the cumulative-counter delta divided by the covered
  interval, in millicores; **CPU peak** is the highest valid interval rate.
- **RAM** reports the time-weighted mean and the **sampled peak** — the largest
  observed gauge value. A sampled peak is not a true lifetime maximum: a
  between-samples spike is not captured.
- **Coverage** is the sum of credited inter-sample intervals. A cadence gap
  (spacing beyond the maximum gap) is excluded from coverage and downgrades the
  record to partial; it never becomes a whole-window total.

Missing boundaries, partial windows, counter resets and cadence gaps produce
explicit `partial`/`unavailable` records with a machine-readable omission
reason (`unbracketed_samples`, `counter_discontinuity`,
`job_too_short_uncaptured`, `overlapping_jobs`, `stale_evidence`, …) — never an
exact-looking total. A measured zero survives as `"0"`.

## Retention and publishing

The collector publishes only the existing minimized projection through the
existing private sidecar (`UsageAttachmentStore`) and CI Health path. The
producer's raw samples, host identities and cgroup details are never stored.
The publication revalidates provenance, lease and epoch under the store locks
immediately before the atomic rename; the published record is bound to the
exact job attempt and survives runner teardown and a sidecar restart.

## Capability matrix and enablement

`cihealth.DocumentedMatrix()` remains the stock-only production contract and
proves no provider-origin join. `cihealth.ProviderCustodyMatrix()` extends it
with the custody class, and only a deployment that has separately reviewed and
installed the producer uses the qualified opener and collector. Without the
installed producer, collection stays disabled and reports the exact missing
evidence (`provider_origin_join_unsupported`); the default readers and the
stock fail-closed behavior are unchanged.
