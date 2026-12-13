# Managed stock GARM bootstrap and pause proxy

This path keeps stock GARM unmodified. It is not a live deployment or completed
capacity-increase authority. Preparation/inspection and the private ingress are
separate prerequisites. The root supervisor alone holds the generated bootstrap
password; the controller container never receives that password or an admin JWT.

## Concrete commands

After the prepared, pinned containers are actually running, a root supervisor can
run `capacity-managed-garm bootstrap <private-boundary.json>`. It performs actual
Docker/kernel topology observation and reaches only the pinned namespace's
loopback stock API over TLS with normal CA/IP verification and the independently pinned DER leaf. The root-owned public trust copy is never read from a controller-writable path. A root-private `bootstrap-attempt.json` is created exclusively
and synced **before** the one first-run request. No retry, process restart or lost
response may send first-run again. Authentication with the same generated
credential can reconcile an uncertain result. A successful authenticated controller
read is bound into immutable `bootstrap-record.json`; credentials/JWTs are never
stored in these outcome records or printed.

`capacity-managed-writer <private-config.json>` opens only an already bootstrapped
session, an existing independently lineage-bound settings journal, and its configured
server TLS identity. It listens on port9445 on loopback in the exact observed GARM
network namespace. Its configuration is:

- `boundary`: the pinned managed topology specification;
- `tls`: existing private CA/certificate/key file references;
- `client_certificate_file`: root-private copy of the public controller certificate;
- `client_leaf`: the exact DER SHA256 leaf of the dedicated controller mTLS role;
- `journal`, `journal_lineage`: existing settings journal and independent lineage;
- `providers`, `pools`, `repositories`: explicit management scope.

Root config/TLS/client-certificate/journal paths require canonical absolute names and root-controlled non-writable ancestors. Controller, proxy-server and stock-server keys must be distinct, even if different certificates wrap one key.

The session uses a dedicated locked OS thread only while entering a pinned network
namespace for dial/listen. It restores the original namespace before unlocking. A
failed restore destroys that locked thread instead of contaminating the runtime.
It inspects actual topology before and after upstream operations, closes access on
observed drift, does not follow redirects or use ambient proxies, and does not
reuse upstream connections. Opening a successor does not clear journal ambiguity.

## Narrow API and real limitations

Pinned mTLS grants only the configured role. No browser/cookie auth, arbitrary
upstream URL, credential forwarding, login route, users API or native API proxy is
provided. The settings snapshot/status routes use existing bounded projections.
`POST /v1/managed/pools/<UUID>/pause` accepts an immutable request ID, reviewed
fingerprint, reason and `disable` and/or `zero_maximum` flags. It traverses the
existing durable intent journal and the existing stock settings client. Minimum
idle is never silently decreased: a zero maximum is rejected when it conflicts
with a positive minimum. Unknown/pending outcomes block new mutations. A pause
neither drains jobs nor releases capacity. Historical exact-request replay is not
a fresh observation.

Only safe pause writes are implemented. Enabling pools, raising maxima, changing
minimum idle, native provisioning or release require the real qualified authority
and lifecycle integration that this module deliberately does not invent. Endpoint
isolation and observed topology are not native resource ownership. JWT expiry
fails closed; re-open uses authenticated login, not a fresh first-run or new journal.
No stock credential is returned to the controller.

Protocol tests use disposable fakes for lost first-run responses and persisted
markers. They do not establish that Docker, network namespaces or a real deployed
GARM process have been qualified. Actual root topology and namespace switching
must pass on the supported host before this can be described as deployable.

## Read-only supervisor opt-in

The private `capacity-managed-writer` configuration accepts `"read_only": true`.
Omitting it or setting it to false preserves the existing behavior. This is an
immutable service option, retained when the listener/session is suspended and
resumed. Changing it requires an explicitly reviewed configuration change and
restart; there is no HTTP switch.

After the existing mTLS/role checks, read-only mode refuses pause, maximum
reduction and every other non-GET route before parsing its body or reaching the
settings manager. Credential metadata POST retrieval is also refused: advisory
and review require only GETs. Existing GET scope, source-inspector role separation and topology checks
remain unchanged. Settings responses advertise `writes_enabled: false`; history
and unresolved intents are not erased or resolved.

This option does not make startup filesystem-read-only: the same protected
journal, session authentication and startup validation remain required. It does
not adopt an existing installation, create credentials, qualify the managed
Docker boundary, or enable advisory planning without its enrolled inputs. No
Compose or live configuration is changed by this option.

## Verify an unpublished disposable deployment

When preparing with `"omit_ingress_publication": true`, set
`"require_unpublished_ingress": true` in the root-owned boundary specification
used by inspection, bootstrap, and the supervisor. This is an explicit
observer requirement, not proof supplied by the installer. The observer checks
each running managed container's configured and effective Docker host bindings
and rejects automatic publication. A port declared by an image with no host
binding is not published. The requirement does not verify an external edge
route or establish that any application service is ready.

### Explicit staged guarded-dir gateway

For a fresh disposable stack, preparation may choose
`"guarded_dir_staged_gateway": true` together with
`"omit_ingress_publication": true`. The observer specification must explicitly
select the same staged mode and require unpublished ingress. Older deployments
keep their exact original command. This mode is neither the administrative
commissioning server nor a substitute for commissioning.

1. Start the exact prepared containers with `controller-config/gateway.json`
   absent. The gateway remains running with no listener, ledger or credentials
   loaded. Inspect the actual stack and run the existing one-shot private stock
   bootstrap; keep the same stock and gateway containers.
2. Enroll the stock source, independent active writer, and exact pools and
   role-specific TLS credentials. The root-supervised source serves on
   `127.0.0.1:9445` in the verified namespace. The active writer is a
   different service; arrange a qualified private route to its pinned mTLS
   listener. A loopback address in another network namespace is not that route.
3. Stage all gateway TLS inputs inside its existing private read-only mount,
   with the gateway identity's permissions. Atomically install the complete
   owner-only `gateway.json` in that mount last. The same gateway process
   starts active-writer mode only with the private listener
   `127.0.0.1:9443` and managed source at `https://127.0.0.1:9445`; existing
   active writer identity, custody and authority checks still apply.
   A malformed, insecure or otherwise invalid present configuration stops
   startup instead of being treated as a pending file.

Before attaching an edge or allowing job intake, qualify both approved pools
and the private authenticated source, writer and gateway paths. A running but
waiting gateway intentionally does not mean active scaling is ready. This
startup mode does not start, activate or place the independent writer itself.
