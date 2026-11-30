# Observation dashboard

Use the gateway's separate `-observer-config` mode for an observation-only
dashboard on an existing stock GARM deployment. This is not the managed
capacity-gateway configuration. The observer refuses all other flags, does not
open an admission database, and never connects to a GARM writer, provider API,
or instance/operation route on Incus. Existing GARM owns runner lifecycle.

The listener is HTTPS on loopback and serves the dashboard at `/admin/`.
The browser sends an owner-only dashboard bearer token with the fixed
`GET /admin/api/v1/observer` request. It does not persist the token to local
storage or cookies. Use separate access control on any external route and do not
proxy the stock reader, Incus API, or any existing management paths directly.

Configuration is owner-only JSON. Required fields:

- `listen`, a loopback address and port; `server_tls`, standard certificate,
  key and CA file paths; `token_file`, a private file containing a randomly
  generated 32-byte token encoded as 64 lowercase hexadecimal characters.
- `stock` fields `endpoint`, `controller`, `server_key_pin`, `client_tls`,
  `providers`, and `repositories`. The endpoint is the existing loopback
  authenticated private stock reader. The provider names and repository IDs
  must match the approved reader scope. Do not supply the human GARM password
  or any GARM API write credential.
  If the private reader's certificate carries a DNS SAN rather than a
  loopback IP SAN, set `stock.server_name` to that exact name; the connection
  still dials loopback using the enrolled CA, client key and server SPKI pin.
- Optional `metrics`, keyed by a dashboard host ID, with `endpoint`, `project`,
  `server_key_pin`, and `client_tls` for each host. Use a separately generated
  Incus metrics-only client certificate restricted to the intended project.
  Never substitute an existing GARM provisioning certificate. The client
  requires normal CA and hostname verification plus a pinned native TLS key.
  If the endpoint is an IP and its native certificate identifies a DNS name,
  set `server_name` to the exact enrolled DNS SAN. This does not change where
  the connection dials, allow insecure TLS, or skip the SPKI pin.
  No new relay or wider TLS class authorization is part of this mode.

The GARM feed lists observed pool supply and queue state, not missed webhooks.
The Incus feed shows user/system CPU time and current memory of observed running
Linux containers. Missing observations are unavailable, not zero. These
samples do not establish host totals, reservations, operation state, job-attempt
identity, or free capacity, and they never feed admission or scaling.

Before rollout, confirm the exact qualified Incus version and credential
behavior for each host, and check the existing stock GARM route and service
still work. Validate the private dashboard's allowed route and anonymous
denials before opening any external route. Rollback removes the observer route,
stops only its service and revokes only its dedicated client certificates.

### Whole-server headroom (optional, independent of guest telemetry)

The dashboard can monitor up to eight named Linux OS instances (including all
non-runner workloads visible to that OS). In the protected observer config add
`whole_hosts`, a map of host ID to the same reviewed SSH inventory target fields
(`address` literal IP, `port`, `user: "garm-inventory"`, exact pinned SSH
`host_key`, `credential_ref`), and `whole_host_key_files`, a mapping from those
credential aliases to the protected local inventory key files. Use the dedicated
forced-command inventory account, not a general login or the Incus provisioning
certificate. Install the matching inventory helper at
`/usr/local/libexec/capacity-host-inventory` on each opted-in host using the
existing restricted-inventory setup and a separately approved artifact. A pre-headroom
shell rejects the new fixed command; the dashboard will show unavailable rather
than fall back to unrestricted SSH. Omit the maps to disable whole-host sampling.

A worker polls independently of browser requests, in parallel with one read per
configured target, at startup and 30 seconds after each pass finishes (12-second
per-pass deadline). Only the most recent in-memory sample is retained. After an authenticated load, the browser refreshes every 30 seconds while the
tab is visible only if the viewer checks the refresh option. Manual load also works. Each host's timestamp is the remote start of sampling.
Clocks should be synchronized; future timestamps beyond one second are rejected
and samples over 90 seconds old are stale. A failed probe labels the previous
observation unavailable; the dashboard does not show it as current.

- CPU is the Linux aggregate idle tick fraction from **two** reads over an
  approximately one-second window. The API reports basis points (10,000 =
  100%); the UI displays percent. I/O wait and steal are not idle. Counter
  regression, zero elapsed ticks, or a missing/unsuitable interval means unknown.
- RAM available is Linux MemAvailable, not MemFree. RAM and root filesystem
  totals and available space are reported in MiB. Disk means space available to
  a non-root process on `/` **only**, not the Incus pool, quota, or another mount.
  Without a separately verified storage-pool binding the pool is explicitly
  unavailable. The observer does not seek a broader Incus certificate to fill it.
- A VM shows the VM operating system, not its hypervisor. A container view must
  not be presented as a physical-host measurement. These data have no authority
  to register a runner, reserve capacity, change a pool, or affect scheduling.

**Optional exact runner-pool reading.** The protected observer config can also
supply `reviewed_runner_pools` (zero to eight items, at most one per whole
host). Each item has `ssh_target_review_sha256` (the reviewed SSH inventory
target's `review_digest`) and `route` (the existing reviewed remote-runner-disk
route object). Use the same host ID in the route and `whole_hosts`. The digest
pins the host ID, literal SSH endpoint, user, host key and credential reference;
do not copy a digest from another host. Configure an independently authenticated
exact-pool endpoint and dedicated mTLS client key. Do not point this at the
native Incus metrics endpoint, GARM or a general filesystem exporter. Reviewed
route configuration and trust requirements are the same as for
`remote_runner_disk` in the gateway.

Only enrolled hosts use the fixed selector-free `garm-host-headroom-boot-v1`
SSH probe. Its current boot identity must agree with the exact-pool enrollment
before a worker sends one bounded (three seconds within the existing twelve
second deadline) mTLS challenge. The gateway validates scope, route, peer,
response challenge and freshness. The browser only reads cached snapshots.
An accepted observation reports pool name and independent timestamps, and total
and available bytes as decimal strings, including a genuine zero available.
Absent, expired, unreachable or rebooted sources never inherit root or guest
counters. Replace stale enrollments through the normal reviewed configuration
path. There is no service discovery, privileged SSH command or effect on scaling.

The GitHub browser suite exercises the actual embedded assets against synthetic
observer records, including exact bytes, local expiry with refresh disabled,
and discarding an in-flight response after the token changes.

The reader is usable with a qualified producer. The bundled inherited-FD sender
still refuses to serve if independent live daemon-to-directory custody cannot be
established. An arbitrary pathname, bare FD, standalone certificate or boot ID
is not proof. This implementation verifies the receiver using a disposable
mutually authenticated peer; it does not claim production sender qualification.

### Incus-reported pool usage (optional, no runner required)

This is a separate display-only metric independent of whole-host SSH, runner
state, or the exact runner-pool reading above. To opt in, add
`incus_reported_pools` to the protected standalone observer config. The map
keys are unique dashboard aliases (up to eight), not a discovered or verified
hardware identity. Each entry has a fixed `pool` name, `endpoint` (direct HTTPS
on the intended daemon's literal IP, no path or query), `server_key_pin` (the
native TLS leaf's SHA-256 SPKI), `client_tls` (CA, certificate and key files),
and optionally `server_name` (the exact enrolled DNS SAN when the listener is
dialed by IP). Do not point it at a load balancer, relay, or shared cluster
address: this panel describes what the selected listener reports.

Use a newly enrolled **dedicated read-only certificate**, distinct from every
observer, stock, exact-runner, or other role key. On Incus 7.0.2, the native
`GET /1.0/storage-pools/{name}/resources` handler requires the
`server:incus` object's `can_view_resources` entitlement. This is a server-wide
read entitlement also used by `/1.0/resources`; it is not restricted to one
pool by Incus. This gateway obtains only the one configured GET (no browser
selectors, root discovery, fallback, redirects, or project queries). For the
server-side identity, separately review an existing fine-grained
authorization policy such as an Incus scriptlet that permits only that
entitlement for the new TLS fingerprint and denies all other entitlements.
Verify the read and a project mutation denial with the dedicated identity
before enabling the source. A built-in metrics certificate is not authorized
for this endpoint; an ordinary project-restricted client certificate can
**modify** its granted projects and must not be substituted. The gateway
does not create accounts, grant access, edit daemon policy, or validate the
complete entitlement policy from a successful GET. If a verified read-only
identity is unavailable, leave this source off. Do not replace the daemon's
`authorization.client.tls-restricted` class policy as part of deploying the
gateway; a class-wide change can affect other clients and needs its own review.

An independent bounded timer polls at startup and 30 seconds after each pass
finishes, in parallel with a three-second deadline. Only the latest in-memory
reading is kept. Failures clear the counters; readings expire after 90 seconds
even if browser refresh is off. The values are labeled **Incus-reported** raw
total and used bytes; they use decimal strings to preserve integer precision.
Incus 7.0.2 omits `used` when it is zero. Missing total, malformed or
inconsistent counters, denial and an unreachable daemon are unavailable.
Neither `total - used` nor the reported value represents user-allocatable
bytes, reserves, a quota, an exact runner allocation, or a placement input.
The reviewed runner-pool status and admission behavior do not change.

Reference: [Incus 7.0.2 endpoint authorization](https://github.com/lxc/incus/blob/v7.0.2/cmd/incusd/resources.go),
[raw byte schema](https://github.com/lxc/incus/blob/v7.0.2/shared/api/resource.go),
and [7.0.2 authorization routing](https://github.com/lxc/incus/blob/v7.0.2/doc/authorization.md).
