# Enrolled Linux host pressure, fixed-command v1 (proposed)

Display-only diagnostics. This contract does not enable monitoring, change
SSH or Incus configuration, grant capacity, or feed admission/autoscaling.
The existing `garm-host-headroom-v1` protocol and dashboard remain unchanged.
The shipped `capacity-host-inventory` and `capacity-inventory-shell` binaries
reject `garm-host-pressure-v1`. Add Server's passive binary-presence hint does
not establish command support, SSH authorization, enrollment, or health.
The protected handoff in [Pressure-only SSH launcher](pressure-ssh-launcher-handoff.md)
is not implemented.

## Producer and wire

- Accept only the literal SSH forced command `garm-host-pressure-v1` with
  empty stdin, no arguments, shell, PTY, forwarded sockets, or caller-supplied
  paths. The intended launcher uses a separately reviewed non-root SSH
  principal and credential dedicated to pressure, never the ordinary
  inventory account. Read only fixed host procfs entries through the approved
  held descriptor. Missing authority is not a missing metric; refuse the
  whole command.
- Return one ASCII JSON object followed by LF and EOF, at most 4096 bytes
  including LF, and normal exit. Decoder rejects extra records, unknown or
  duplicate keys (including nested), missing keys, wrong types, malformed
  bounds and oversized output; use transport cancellation on overflow.
  Required keys, with exact representations:
  
  | Key | Type and source |
  | --- | --- |
  | `version` | Integer literal `1` |
  | `boot_id` | Canonical lowercase nonzero UUID, `/proc/sys/kernel/random/boot_id` |
  | `memory_total_bytes`, `memory_available_bytes`, `slab_unreclaimable_bytes` | Null or decimal uint64 strings; `MemTotal`, `MemAvailable`, `SUnreclaim` from `/proc/meminfo` respectively (kernel kB × 1024, checked) |
  | `memory_full`, `io_full` | Null or object described below; only the full row of `/proc/pressure/memory` and `/proc/pressure/io` respectively |
  | `swap` | Null or object described below; bounded pair from `/proc/vmstat` |

  PSI objects have exactly `avg10_hundredths`, `avg60_hundredths`,
  `avg300_hundredths` (JSON integers 0–10000, hundredths of a percent) and
  `total_us` (decimal uint64 string, cumulative microseconds). These are stall
  windows, not utilization or device/job attribution. Swap has exactly
  `in_pages`, `out_pages` (decimal uint64 strings, per-window deltas of
  `pswpin` and `pswpout`) and `elapsed_ns` (positive decimal uint64 string,
  1–5 seconds inclusive, measured with a local monotonic clock between the
  two observations). Decimal strings are digits only, no leading zero except
  `"0"`, bounded to uint64. Known total must be positive; refuse inconsistent
  memory fields (available or slab greater than known total).
- One process, one authenticated SSH session, one bounded attempt. Bracket all
  procfs reads with boot ID reads; require both IDs to match. Collect memory and
  PSI within the same attempt as the swap window, not from cached reads; these
  reads are bounded but not an atomic kernel snapshot. A missing, unsupported,
  malformed or ambiguous observation is null for its field or inseparable
  object, never an invented zero. A counter reduction, invalid elapsed window
  or missing swap baseline gives null; a changed/unproved boot refuses the
  entire response. No fallback to guest/cgroup files. At least one metric must
  be present. Consumers may derive pages/s from the paired window; a byte rate
  requires separately proved base page size, not a 4096-byte assumption.

## Consumer and display

- Transport binds the configured host locator to the actual verified SSH
  server key and actual client signer on this same command session. Hash
  canonical DER SPKIs and combine them with the returned boot ID as the
  observed identity, not bytes claimed by the response or copied from a pin
  list. A boot ID alone does not establish host origin: independently review
  the current consumed enrollment/daemon/connection, same-host Incus-to-OS
  boot linkage, exact observer principal, keys, command and revisions. Use a
  separately opted-in role scope; do not reuse a v1 headroom review as approval
  for the new command. Absent or mismatched binding refuses all values.
- Reuse the lease model in `internal/enrolledmonitoring/gate.go` and
  `internal/observerview/enrolled_headroom.go`: stable review generation across
  the read, same-read identity, bounded acquisition, and live revision check at
  publication. The controller records trust/freshness times, not the host
  wall clock; derive expiry from the earlier of acquisition start + 90 seconds
  and the independently reviewed lease expiry. Cap acquisition at the
  enrolled gate's 12 seconds and respect shorter parent deadlines. A transport
  or review refusal is unavailable, not a cached success.
- Poll in the background; the dashboard never initiates SSH. While a sample is
  current display null as “not reported” and observed zero as zero. Expired
  sample is stale and strips all metrics; revoked/mismatched identity is
  unavailable and strips all metrics. If rendering cached data, use
  server-relative expiry minus browser elapsed time; neither refresh nor
  changed local wall clock extends expiry.

Existing seams: `internal/hostinventory/headroom_linux.go` (forced empty-input
command), `internal/sshinventory/client.go` (pinned fixed transport and byte
caps), and `internal/observerview/headroom.go` (background reads and scrubbed
availability states). Existing headroom already displays MemAvailable; the
new value is not a fallback for missing headroom or proof of Incus pool usage.

## Guarded writer site

The managed GARM supervisor can opt into the exact roster read with
`tier3_site_assignments`. It compares the entire GARM pool collection with
the dedicated site's enrolled pool set before applying its public projection.
The canonical writer can then serve the verified roster to its pinned
operator role with `--allow-tier3-site-assignments`.

`capacity-gateway --tier3-pressure-control /private/pressure-controller.json`
uses the pinned writer client and an independently retained, root-private
collector epoch directory. The signed bundle covers the verified site roster
digest, exact observer configuration and role files. The supervisor launches
the collector with UID and GID 65532, no supplementary groups or capabilities,
and inherited `NoNewPrivileges`. The collector authenticates its root parent
over a private socket and verifies its revocable lifetime, signed bundle and
live transport identities before listening. It can retain bounded history
when the signed manifest explicitly supplies retention.

The optional [systemd service](../deploy/managed-control-plane/garm-tier3-pressure-supervisor.service)
uses a read-only configuration mount. Keep the private observer inputs at
mode 0600 under root-controlled parents, owned by UID 65532. The collector
refuses files on writable mounts. The operator trust record stays root-owned
at mode 0444. Keep writer operator TLS keys in root-only files. Give the
collector a separate managed read certificate enrolled with
`tier3_collector_leaf` and `tier3_collector_certificate_file`; it can read the
approved managed inventory and roster. The collector does not receive source
credentials with settings-write or registration access.

The supervisor withdraws a collector when trust or the live roster changes.
It waits for the original process to be reaped before recording the epoch's
completion. A missing completion record or rolled-back epoch directory
requires independent investigation before restarting. The ordinary observer
and the host-pressure placement option remain disabled by default.

### Managed replacement and advisory placement

The managed supervisor's `tier3_site_cutover` identifies the same independently
retained epoch directory by its device and inode. Site replacement startup
takes its exclusive cutover lock before loading the new TLS and site configuration.
The previous epoch must have a matching reaped record. After the first epoch,
the prior writer client must pin the exact retained writer identity and read
its fenced generation. Configure the next epoch only with the separately
approved managed assignments and credentials. The managed writer holds a separate
exclusive owner lock for the service lifetime. It records the managed birth
before loading each generation's credentials. An interrupted startup with a
managed birth and no matching collector reap keeps the site unavailable for
replacement. Retain the birth and custody records for operator investigation.

Physical PSI feeds the sustained-pressure policy only after both independent
reviews and the authenticated sampler succeed. Enable the optional policy by
signing the advisory database identity, independently retained hold revision
and evidence digest, and a separate recovery key digest. The database belongs
to the advisory authority and its backup domain, separate from the capacity
ledger. An interrupted window never clears a durable hold. Recovery requires
the exact hold revision, independently authenticated operator, and fresh
uninterrupted healthy measurements taken after the hold. Place the optional
pressure database in its separate writable UID 65532 directory (mode 0700)
with root-controlled parents. Keep the root-only epoch journal and the hold
database together with their independently retained pins during backup and
restore.

The optional `--allow-tier3-pressure-advisory` uses the pinned observer TLS
with `tls.ca`, a read token, host, roster digest and epoch. On the preview gateway, provide
`allocator_advisory.tier3_pressure`. On the stateless active gateway, provide
`active_tier1_writer.tier3_pressure` for the bounded site. The active allocator
checks authenticated pressure immediately before issuing a fresh grant batch.
The writer generation and each candidate's current host, native domain and
pool revision must match the signed site. Pressure, stale clearance or missing
authority stops the new batch. The pressure reader has no writer or stock GARM
credentials.

An unused grant is only a capacity commitment. To hold its conversion to a
new runner as well, configure the same reviewed read-only observer pins in the
active writer's `tier3_pressure` block and pass
`capacity-tier1-writer serve --allow-tier3-pressure-admission` alongside the
existing writer opt-in. The gateway's advisory flag alone does not prevent a
previously issued grant from reaching CREATE. When the writer gate is enabled,
it checks the bounded authenticated clearance against the current generation,
host binding, domain and pool revision before journaling a first CREATE or
committing direct stock admission. Missing or held clearance refuses fresh
creation without consuming the grant. The writer reads the independent
observer before opening the ledger transaction and accepts clearance only
within both a five-second boot-time window (including suspend) and the signed
observation's wall-clock freshness limit. It rechecks after local authority
reads and before publishing the first operation; expiry rolls back local
admission. This is a short clearance lease, not atomic revocation across services:
an already admitted operation may finish after pressure changes. Exact
recovery, retirement, consumed placements and running jobs do not depend on
the pressure observer.
