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

## Optional raw server and storage counters

Add either or both configurations to the same protected observer configuration.
Omit them to keep the existing behavior. The dashboard's existing TLS, token
and read-only stock configuration are unchanged. The browser refreshes automatically only if the viewer
checks the option; the existing manual load still works.

- `whole_hosts` maps display IDs to existing pinned SSH inventory target
  settings. Use the existing `garm-inventory` account, a reviewed host key and
  ordinary inventory credential reference. `whole_host_key_files` resolves
  those references to protected private-key files. The installed inventory
  helper at `/usr/local/libexec/capacity-host-inventory` needs to recognize
  the fixed `garm-host-headroom-v1` command; older binaries return unavailable.
  If an existing helper needs replacement, use a separately approved artifact
  update. The observer never installs it or changes `authorized_keys`. The
  command takes no input and requires no elevated privileges. CPU idle is sampled over a real interval and excludes I/O wait
  and steal. RAM uses MemAvailable, and disk counts cover the OS filesystem at
  `/` only.
  For these static targets, expand **Whole-server history** to chart measured
  CPU non-idle time, available memory and root filesystem capacity. The
  observer holds up to 120 samples per target for one hour in memory. The chart
  preserves samples during an outage and presents them as history. Enrollment
  based pressure history uses its own reviewed retention and authorization.
- `incus_reported_pools` maps display IDs to a fixed pool, literal-IP HTTPS
  endpoint, pinned server key and an operator-supplied read-only client TLS
  credential. Use a distinct certificate authorized only to read server
  resource observations. The optional `server_name` selects a certificate SAN
  without changing the pinned socket destination. The fixture verifies the
  named pool resources read on Incus 7.0.2. It reports driver-reported total
  and used bytes even with no running guests. It does not require SSH for
  this pool observation or a stock allocation receipt.

These sources poll in the observer independently of browsers and runner
inventory. A missing, denied or expired observation is unavailable, not
an invented zero. Root usage never substitutes for Incus pool usage. Neither
counter describes bytes available to a runner, allocation custody, hard quotas,
admission, or scaling. The patch does not install a credential, alter any
Incus authorization, or enable a deployment.

Use the [host pressure operator guide](host-pressure-triage.md) to read
missing and stale observations, compare a CI slowdown with the correct
sample window, and check the authority for any placement action.
