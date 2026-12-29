# Separate read-only administration surface

This page describes the experimental **read-role SQLite ledger view**, not simulated data. Its read credential does not authorize policy writes, Garm settings writes, explicit onboarding probes, runner deletion or release. The shared admin listener can additionally serve separately configured and authorized [ledger policy controls](admin-ui.md#experimental-ledger-policy-editor), [Garm settings](garm-management.md) and [onboarding preflight](incus-onboarding-preflight.md). Those optional capabilities do not provide a complete drain workflow. The provider's mTLS scope and startup provisioning flag remain separate.

## Optional configuration

The admin listener is OFF unless the private gateway configuration includes an `admin` object:

```json
{
  "admin": {
    "listen": "127.0.0.1:9444",
    "tls": {
      "ca": "/private/gateway/admin-ca.pem",
      "certificate": "/private/gateway/admin-server.pem",
      "key": "/private/gateway/admin-server.key"
    },
    "token_file": "/private/gateway/admin-read.token",
    "assets": "/trusted/read-only-build/web/dist"
  }
}
```

This is a fragment, not a complete deployable configuration. Endpoints and paths are generic examples. The listener must be an explicit loopback IP/port, uses TLS 1.3, and needs a server certificate covering that exact IP/hostname. Never bypass browser warnings or disable verification in the application. A private CA may require a separate user-approved trust setup.

The token file contains 32 cryptographically random bytes encoded as **64 lowercase hexadecimal characters**, optionally followed by a newline. Generate it with a trusted cryptographic tool into a new owner-only file, never into a repository, URL or command-line argument. Every config/CA/certificate/key/token file must satisfy the owner-only regular-file rules. Use separate OS identities for gateway and Garm, and keep the trusted static build directory unwritable by repository jobs or unrelated users. Empty `assets` gives an API-only listener; no fixture UI is supplied as a fallback.

The UI sends the read token only in an Authorization header and retains it only in tab memory. It is a scoped read credential, not a browser-safe public value. There is no cookie/session auto-login, permissive CORS, URL-token acceptance or provider credential in the UI bundle. File replacement/token rotation takes effect after restart; full OIDC/session management and a reviewed credential-rotation service remain future work. The paired [React client](admin-ui.md) does not expand this read-only credential role.

## API and data boundary

The baseline read-role endpoint is same-origin `GET /admin/api/v1/overview`. It returns global/host/pool budgets and conservative allocations, last-observed health/freshness, admission readiness, experimental startup provisioning enablement, accounted state counts and recent target/mode audit events. It deliberately omits bootstrap, callback URLs, bearer/Incus keys, provider faults, guest userdata, instance names and arbitrary job details.

When their respective backend configuration is present, the read role can also use `GET /admin/api/v1/garm` for scoped settings discovery and `GET /admin/api/v1/onboarding` for configured preflight discovery. These are distinct from the ledger overview; discovery does not authorize writes or execute an onboarding probe. Management actions require their separate credential and applicable opt-ins described in the linked feature guides.

All overview counts come from one consistent ledger snapshot. Linked inventory is deduplicated against reservations; unknown/failed/missing work remains charged. These are declared allocations, not measured CPU/RAM utilization, guaranteed available slots, historical usage telemetry or a fresh physical-host probe. The timestamp identifies the served snapshot. Positive readiness does not qualify all physical scopes or production safety.

Each host also includes a non-destructive drain assessment: last-observed allocation counts and explicit blockers. It never grants delete/release permission or infers drain completion from zero rows or a mode. Existing idle runners can still accept jobs. See [job-safe retirement limits](job-safe-retirement.md).

## Read cancellation isolation

Ledger overview reads use an independent **SQLite `mode=ro`, `query_only` deferred transaction**. A browser disconnect/cancel rolls back only its view and cannot poison the shared admission writer. Expired readiness is displayed as false without modifying metadata/audit; admission/dispatch and reconciliation still enforce and persist their own freshness guards. Closed or poisoned writer state fails the view closed. The conservative ambiguous-write-commit handling is unchanged.

Tests cancel just before a read commit repeatedly, reject writes on the read connection, verify ordinary admission still works, and retain the original ambiguous-commit poison test. The admin read token has no policy/provisioning write authority, even when experimental provider provisioning is enabled.

## Static delivery and shutdown

The public app shell contains no private ledger data. Assets are confined with `os.Root`, exact single-level names/extensions, no-follow/nonblocking opens, regular-file/size checks and no directory listings. API responses and assets use no-store, no-referrer and a restrictive same-origin Content Security Policy. No raw errors, request bodies, token or URL are logged.

The optional admin server shares lifecycle with the provider service but not its authentication role. Startup validates private full JSON configuration before serving; shutdown closes both listeners. Actual TLS lifecycle tests cover unauthenticated versus authenticated admin reads, provider reserve behavior, denied cross-role create attempts, failed authoritative reconciliation and shutdown.

The read-only configuration shown here does not enable management actions or deploy infrastructure. Scoped management authorization exists under the separate feature contracts; individual operator attribution, safe retirement/release and installed physical-host qualification remain incomplete. A successful read or discovery response is not production qualification.

## Personal operator sessions

Set operator_sessions on the standalone admin, fleet dashboard listener or
job usage dashboard. Configure absolute client_ca_file, roster_file and
audit_file paths outside served assets. Use owner-only regular files in a
protected directory. A commissioned writer requires the existing operator
CA set. Never broaden those roots to enroll a reader. Every browser must
present a verified TLS 1.3 certificate, including for the shell. Existing
bearers, pinned operator leaf, delegated scope and origin checks still apply.
An operator window can only restrict access further.

Each roster line contains five fields separated by single spaces. Use a unique
non-secret audit alias (lowercase letter followed by up to 47 lowercase
letters, digits, underscores or hyphens), lowercase SHA-256 of the DER client
leaf, RFC3339 inclusive start, RFC3339 exclusive end and read or operate.
Use read for GET and HEAD only. Windows last at most ten minutes. Use at most
256 distinct leaves and never reuse an alias for another person. Replace the
file atomically to revoke or change access. Issue a new time window after
revocation. Missing, malformed or empty rosters deny access.

Before upgrading four-field rosters, stop the listener, retain the existing
ledger and identity files, assign an explicit role to each entry and prepare
a dedicated mode 0600 audit file with just operator-access-v1 and a newline.
Deploy matching console assets and restart with the session configuration.
Startup refuses missing or unsuitable files. To recover, keep the listener
closed, restore protected files, rotate grants and restart. Never clear the
ledger or remove the gate to recover access. Legacy deployments remain
unchanged until explicitly configured.

Review the displayed alias, role and expiry before signing in. Each tab
holds an independent key only in memory. The server expires it after two
minutes without an activity message. Polls do not renew it. Sign out all
tabs revokes keys for the certificate on this listener and clears same-origin
tabs. Disconnect within a panel clears that panel's state. Revoking a roster
entry also stops pending response delivery. A committed action may still
have completed. Reconcile the original operation before retrying.

The session endpoint uses an explicit same-origin action header and no cookies.
The dedicated append-only access journal syncs sign-ins and API attempts before
dispatch and records logout. Match X-Operator-Reference to the alias, role,
certificate fingerprint, time and method. The fingerprint correlates with
writer actor records. This log records attempts, not commit receipts. Protect
and rotate it separately during a stopped interval. Never include tokens,
session keys, query parameters or request bodies in incident reports.
