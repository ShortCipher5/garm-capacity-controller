# Managed stock control-plane boundary (under construction)

No deployment or writer activation is performed by this source. Arbitrary remote
GARM URLs do not gain single-writer authority. A generated configuration is not
observed runtime evidence, and an isolation snapshot is not a permanent permit.

`capacity-managed-garm prepare PRIVATE.json` is root-only and creates a **new**
private directory. It refuses existing paths, rootless preparation and writable
parent directories. Separate private UID65530 GARM configuration/state, UID65532
controller configuration/state and UID65531 public ingress files are prepared.
The bootstrap/admin credential remains in root-only supervisor-admin, which is
never mounted into any service. Controller credentials are only scoped mTLS
client credentials for the privileged proxy, not stock admin credentials.
Fresh high-entropy JWT/database/admin secrets never appear in output or Compose
environment variables. Existing GARM databases/users/tokens are not adopted.

The generated Compose document is disabled behind `managed-control-plane`, has
no restart policy or host networking and, by default, publishes **only ingress
port8443** (the explicit omission option is described below).
Stock GARM binds TLS admin API127.0.0.1:9998; controller and ingress share that owned
namespace under separate non-root identities, read-only filesystems, no added
capabilities and no-new-privileges. No Docker socket is mounted in those services.
The operator must supply reviewed immutable local images, ingress TLS material
and initially read-only controller configuration. No stack is started by prepare.
The exact stock GARM v0.2.2 amd64 command is
`/bin/garm --config /etc/garm/garm.toml`. The generated command overrides the
upstream default config path and explicitly clears the image entrypoint.
Inspection requires the same configured and observed command, not an alias or
fallback. This path contract is not installed-stack qualification.

`capacity-managed-garm inspect PRIVATE.json` is a root-supervisor read-only step:
it authenticates the local root-owned Docker socket peer, inspects exact pinned
container IDs/images, users, commands, namespace, ports, privileges and mount
separation; enumerates other running containers; and reads actual kernel network
namespace/listener state. Missing, changed or inaccessible facts refuse the check.
The opaque observation can open only its exact network namespace, pinned by
process start time and kernel inode, within five seconds. This descriptor does
not extend authority: the supervisor rechecks topology for each operation.
The trusted host root/container orchestrator is outside this isolation threat
model. A compromised root can replace containers, namespaces, credentials or code.

**Still required before activation:** independently reviewed combined bootstrap/proxy
startup, real stock-host qualification, credential renewal and native execution
authority. The source now includes first-admin recovery and an authenticated
pause-only proxy; neither permits capacity increases. The observer currently supplies no write permit. The rootless
unit tests do not qualify a real Docker topology or deployed stock GARM.

## Exact public route contract

Source: pinned stock GARM `154638445c3949c1958b01812f69d9a1e4d82684`,
[router](https://github.com/cloudbase/garm/blob/154638445c3949c1958b01812f69d9a1e4d82684/apiserver/routers/routers.go#L145-L208).

- POST `/webhooks` and the configured controller UUID suffix (optional trailing slash).
  Before first-admin initialization the UUID may be empty; suffix routing remains
  disabled until the actual discovered controller UUID is configured.
- POST `/api/v1/callbacks/status` and `/api/v1/callbacks/system-info`.
- GET the exact metadata endpoints: runner-metadata, runner-registration-token,
  credentials/single-filename, system/service-name, systemd/unit-file,
  system/cert-bundle, tools/garm-agent, tools/garm-agent/numeric-object-ID,
  tools/garm-agent/numeric-object-ID/download, install-script.

The stock file-object ID parser is numeric, not UUID. Metadata/callback routes
retain stock instance-token middleware; webhook HMAC headers/body are forwarded
unchanged for stock verification. The proxy never supplies management credentials.
No login, first-run, controller/admin API, UI, general prefix routing or OPTIONS
browser interface is exposed. Queries, escaped paths, path traversal, absolute
URLs, upgrades and method-override headers are rejected or stripped. Upstream
redirects are rejected rather than followed or exposed. Only literal loopback
HTTPS upstreams are required by the managed ingress command; public ingress is TLS.
The separately prepared certificate has IP SAN127.0.0.1 and its DER SHA256 pin
is recorded in the root manifest. GARM alone receives its private key; root and
ingress receive only public certificate copies. Credential-bearing root calls
verify the peer on every TLS connection, closing listener-replacement races.

This allowlist is source-reviewed and synthetic-transport tested, not yet a full
stock runner bootstrap/download qualification. Production remains disabled until
that full qualification and the independent enforcement review pass.

Managed images must have no baked environment beyond the fixed PATH. The observer pins actual Docker Path/Args, empty entrypoint, working directory / and that exact environment. Compose cannot erase arbitrary extra baked image environment entries; such images are refused. All privileged preparation/secret ancestors must be root-owned and not group/world writable.


Controller `garm.managed_proxy=true` uses explicit mTLS credentials and
`proxy_server_key_pin` to read inventory from the root proxy, without a stock
TokenFile. It refuses simultaneous token configuration, legacy settings writers,
and preparation/provisioning mode. Startup does not require the supervisor
already listening: unavailable inventory retains blocked admission and retries
through the existing reconciliation loop. The response projects only state and
identity; private job details become a busy marker and secret fields are removed.
Every authorized-provider row remains visible, including unknown pools.

This first controller integration is **inventory only**. Managed demand discovery,
enrolled source identity and capacity-increase dispatch remain separate work;
the existing grant cycle is not activated by this mode.

## Preparation without host-port publication

Preparation input may explicitly set `"omit_ingress_publication": true`.
The default remains unchanged. When selected, the generated GARM service omits
only the Docker Compose `ports` field; all services, namespace sharing, ingress
listener and other settings remain unchanged. Preparation metadata records the
true option as an additive field; the default v1 metadata remains unchanged.
There is no repository runtime reader treating this metadata as authority.

This is only launch intent: **no Docker host-port publication requested**. It is
not network isolation, immutable runtime enforcement or a read-only guarantee.
Container-IP/bridge reachability and future topology changes remain separate.
The existing verifier accepts absent publication but does not enforce that it
stays absent. No actual host-port availability, collision, reachability or
successful startup is established by rendering this configuration. Public
callbacks/webhooks cannot rely on the omitted published port.

## Stock v0.2.2 site egress proxy preparation (not installed)

The upstream pinned stock release [`fdb779af3b7e467cb71c6a77be2187e41bdfcef8` configuration](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/config/config.go) (blob `d5d6a535333cc0981786721797536c5080d95bdf`) reads `[proxy]` with `http_proxy`, `https_proxy`, and `no_proxy`. `NewConfig` applies the configured nonempty values to both uppercase and lowercase process environment variables. It has no proxy listener identity, certificate pin, or custom CA field. This is not proof that every outbound path obeys the proxy.

`RenderManagedProviderConfigurationWithStockProxy` is a pure, explicit opt-in preparation primitive. It accepts the exact generated no-proxy base and an independently approved, canonical RFC1918 IPv4 literal with port (such as `172.28.1.1:19446` as a non-deployable example). The single deterministic block uses `http://<approved-bridge>` for both stock HTTP and HTTPS proxy fields. It never accepts caller-supplied TOML/URLs, credentials, DNS, alternate address or port, arbitrary `no_proxy`, CA fields, or provider environment overrides. `ValidateManagedProviderConfigurationWithStockProxy` compares the entire document to the exact independently supplied endpoint and generated canonical provider sections. With no opt-in, the existing renderer and validator continue to produce and require the original byte-exact no-proxy configuration.

These helpers **do not establish or observe a trusted egress transport**. The existing live `ProviderPathObserver`, default preparation command and restart/activation paths remain on the original strict no-proxy check unless supplied the explicit `StockEgressBinding` described below. Do not switch the observer to the proxy-aware validator merely because a private IP resolves or the config parses. An installed site must first have a separately reviewed, supervisor-owned egress broker bound to the specific approved host bridge listener; network/kernel rules restrict it to the exact private GARM namespace/source/generation and prevent direct Internet routing and bypass. The broker must reject arbitrary proxy traffic, plaintext egress, non-HTTPS CONNECT destinations, unapproved hostname/ports, private/loopback/metadata targets and DNS re-resolution escapes. No extra container may enter the managed namespace outside the existing topology contract. Keep end-to-end stock TLS validation and distinct provider credentials; GitHub App authorization remains limited to the independently approved repositories, since a CONNECT broker cannot authorize encrypted API paths by inspection. Provider loopback remains local and is not a reason to allow arbitrary proxy exclusions.

Before using the explicit opt-in observer route, qualify the actual broker identity, endpoint, listener generation and non-bypass egress policy independently and bind that evidence to the reviewed site configuration and observed managed topology. Exercise successful private stock bootstrap and approved GitHub connectivity, reject wrong listener/peer/hostname/private or metadata targets and direct network egress, and fail closed on broker loss/replacement/restart until a newly reviewed successor is enrolled. The configuration fixture tests are not installed egress, provider, writer or two-repository turnover evidence.

### Disposable stock egress relay and independent binding

`capacity-stock-egress` is a separate root supervisor program, not a GARM or guest sidecar. Its only destination is literal CONNECT `api.github.com:443`; it never terminates TLS or receives an API token, rejects other CONNECT authorities, plaintext HTTP, proxy credentials/body headers, mismatched or missing TLS SNI, and ECH/fragmented ClientHello. It requires one independently reviewed public IPv4 DNS answer to remain in the bounded current DNS result set, resolves only the fixed hostname and dials the exact literal without a second lookup. Both pumps have bounded bytes and deadlines; generation drift closes the listener and existing streams. This is intentionally **not** a runner job proxy, release download mirror, or general web proxy. No repo/path authority is inferred from the tunnel: the separate narrowly scoped GitHub App remains mandatory.

The exact stock source defaults ([`util/appdefaults/appdefaults.go`](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/util/appdefaults/appdefaults.go), blob `faf93ad8566e527473951480bbce8542a136775a`) set the public GitHub API base and garm-agent release metadata URL on `api.github.com`, with a different uploads URL. [`util/github/client.go`](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/util/github/client.go), blob `e96b2e7c4ed1a97ccf4946ed4cc429c291421421`, shows runner/application metadata list operations through that GitHub API client; [`runner/metadata.go`](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/runner/metadata.go), blob `0784863e47f28ea063a35ac8a67dc4b309b8c850`, returns external runner download URLs and local GARM agent object download URLs to callers. Release redirects/downloads, uploads, scalesets, API redirects to other hosts, and guest runner egress remain held unless separately reviewed; use existing locally pinned approved agent/runner artifacts and mediation where applicable. These source observations are not proof of every stock runtime connection required for the two-repository trial.

For a disposable site only, commission a dedicated private network with no direct Internet routing from the namespace even prior to stock boot. Use one exact RFC1918 host bridge prefix (`/24` through `/30`), one `eth0` guest address plus loopback, and exact host proxy address. The newly commissioned network must be Docker local `bridge`, `Internal=true`, IPv4 only, exact IPAM gateway/subnet, no options or extra members, and labeled `capacity.disposable-stock-egress=true`. Never adopt an existing unlabeled network. Stock process UID is 65530. The observer uses the managed topology and pinned namespace FD to inspect real kernel IPv4 interface addresses and the entire stateless numeric nftables ruleset; it requires precisely this table, with no other NFT objects or embedded Docker DNS NAT rules:

```
table inet garm_stock_egress {
 chain output {
  type filter hook output priority 300; policy drop;
  ip daddr 127.0.0.11 drop
  oifname "lo" accept
  meta skuid 65530 ip daddr <approved-host-bridge-IP> tcp dport <approved-proxy-port> accept
  # optional, only if independently configured for this active site:
  meta skuid 65532 ip daddr <approved-writer-bridge-IP> tcp dport 19440 accept
  meta skuid 65532 ip daddr <approved-host-bridge-IP> tcp dport 19443 accept
  meta skuid 65532 ip daddr <approved-host-bridge-IP> tcp dport 19444 accept
  meta skuid 65531 ip daddr <approved-host-bridge-IP> tcp sport 8443 ct state established ct direction reply accept
 }
}
```

This is an acceptance specification. Use only a fresh disposable network; do not change existing host/pool firewall policy. Initial startup is held until `capacity-stock-egress preflight-network <root-config>` independently observes the empty dedicated internal network and exact created-but-stopped stock container configuration (static peer address requested, no extra network, no host publication or privilege, DNS fixed to container loopback `127.0.0.1` with no search/options). The actual transition must recheck before start. Internal network isolation and the literal proxy destination remove the direct Internet route before policy enrollment; the staged gateway initially has no config and no external access. After stock boots, runtime inspection requires only the stock endpoint on this network (gateway and ingress share its network namespace) and no Docker-reported default gateway. No Internet-capable network is attached later. This must be verified on the installed site, not inferred from config alone.

Docker can create its embedded DNS NAT rules before the namespace firewall exists. A dedicated `StockEgressFirewallCommissioning` JSON, containing the exact `config` and an initially absent `expected_boot_ruleset_sha256`, is read by `capacity-stock-egress observe-boot-firewall <root-config>`. It accepts only empty rules or the scoped stock Docker IPv4 DNS NAT table/chains/rules, and binds actual ruleset bytes, boot namespace generation and approved site config; independently review that observation. After recording the exact hash, the distinct authorized operation `capacity-stock-egress --allow-disposable-stock-firewall-commissioning <commission-config>` performs one atomic replacement of that confirmed private namespace's nft rules via the pinned namespace FD, not host nft. It refuses drift, unknown tables/rules, wrong network, any other member, or a replaced generation. The exact new rules are re-observed after installation. Explicitly drops the embedded resolver IP even though it may still own a loopback socket; no external DNS through Docker. Only the supervisor relay resolves the approved API hostname. nft JSON output and boot isolation require installed qualification; no operator should clear rules manually if this preflight refuses.

Optional `writer_endpoint` must be the actual reviewed host bridge writer passthrough at TCP19440; optional `owner_a_endpoint` and `owner_b_endpoint` must both be on-link on the same independently approved host bridge IP at fixed TCP19443 and TCP19444 respectively. Optional `ingress_peer` is the exact on-link host bridge IP receiving established reply-direction TCP traffic from UID65531 source port 8443; no general established or NEW outbound rule. Initial transition keeps these fields empty because the staged gateway config is absent and ingress unpublished. Active commissioning uses only actual approved endpoint values consistent with the gateway/site topology; remote owner and ingress mediation requires distinct independently installed root relays and actual private target/leaf enrollment, not remote routes from the container. Changing routes requires a fresh independent config/generation review rather than silently changing access. No general forwarding or additional namespace container is admitted. Actual accepted TCP sockets must have a matching established tuple and UID65530 in the observed stock namespace `/proc/<pid>/net/tcp`; address-only identity is insufficient. Host administration remains trusted, and root-only fixed `nsenter`/`ip`/`nft` binaries and kernel inspection must be available. Any different policy representation or additional object fails closed until source-reviewed.

Prepare a root-owned mode-0600 configuration file with `StockEgressConfig` fields: `boundary` (existing managed `Specification`), `listen` (host bridge IP:port), `peer` (exact eth0 IP), `bridge_cidr`, `network_id` (full ID of the separately labeled internal Docker bridge), `destination_ipv4` (independently approved real public answer), `expires_at` (canonical UTC RFC3339, future and at most 24 hours), and initially omit `expected_generation`. The approved expiry is part of the review fingerprint and closes established relay tunnels at expiry, not just future requests. The CLI `capacity-stock-egress observe-generation <root-config>` is a **read-only** observation of a running isolated namespace; verify actual kernel/firewall evidence and review the returned fingerprint independently. After recording that exact pin in `expected_generation`, the separate authorized disposable command `capacity-stock-egress --allow-disposable-stock-egress <root-config>` binds the listener; it continually rechecks exact original config bytes and generation. It never modifies network settings or starts GARM. There is deliberately no auto-refresh/retry into a successor generation or expired approval.

For the opt-in provider observer only, `ProviderPathPins.stock_egress` accepts a `StockEgressBinding` containing `config` (exact reviewed `StockEgressConfig`), `config_path`, `relay_pid`, `relay_executable_sha256` (independent reviewed build digest) and `expected_listener`. Use a separate private binding configuration with `expected_listener` initially absent for `capacity-stock-egress observe-listener <binding-config>`; independently review the root process, exact invocation/config, executable, actual listener inode and observed kernel/site generation before recording the resulting pin. The observer checks this against the actual stock topology and canonical proxy-aware configuration on every check; it is only allowed with the exact reviewed standalone stock v0.2.2 ELF pin. The original no-proxy route is unchanged if the optional field is absent. No writer authorization is created by observing these fingerprints.

A stopped stock process cannot be preflighted as running. A controlled restart creates a different process/namespace generation, revoking any old relay and invalidating its binding; the current restart adapter must hold until a fresh independently reviewed successor relay and binding are commissioned. The site must prove fail-closed boot before policy, direct egress denied even with proxy bypass attempted, actual nft syntax/runtime support, stock connectivity and all required tool/metadata routes, interruption/revocation and successor approval. External ingress/webhook delivery and guest execution mediation remain separate qualification blockers. Local tests run real TCP and end-to-end TLS to an isolated fixture, not GitHub or installed infrastructure.

### Same-generation staged-to-active policy transition (source candidate)

The initial staged namespace has no writer/owner/ingress role rules. An active site cannot append them ad hoc. `StockEgressPolicyTransition` is a typed `old` (the real currently running and independently approved `StockEgressBinding`) and `new` (`StockEgressConfig`, same exact topology, bridge, stock proxy, approved GitHub IPv4 and expiry, with `expected_generation` absent). Only the single transition from **zero old roles** to a required writer role and optional two exact owner and ingress roles is allowed. It cannot extend expiry, change network/identity, alter existing roles, switch upstream, refresh approval, or roll back.

`capacity-stock-egress observe-policy-transition <private-transition-config>` requires `expected_transition` initially absent, checks the actual old listener and exact firewall bytes, and emits the digest binding the exact new config to the same old process/namespace and policy generation. Independently inspect and record that digest. A separate explicit `capacity-stock-egress --allow-disposable-stock-policy-transition <approved-transition-config>` rechecks the old binding and creates a synchronous root-owned exclusive claim in the deployment's supervisor directory keyed by the old generation before any side effect. One old generation can yield only one attempted transition even after process restart; failure leaves the durable claim and fails closed. Every new relay invocation acquires the root-owned supervisor directory lock, refuses any exact-generation claim entry (including partial files, symlinks or directories), and holds the lock through listener bind. Transition claim creation uses that same lock and rechecks the old listener inside it, preventing a racing restart from bypassing a consumed claim. The incumbent monitor does not treat the claim as cancellation; the transition intentionally stops its exact pidfd. It uses a pidfd for the exact authenticated old relay, sends SIGTERM, waits for exit (not SIGKILL), reserves the now-free proxy port, verifies the unchanged old policy bytes and namespace again, and atomically replaces only that pinned private namespace ruleset. It verifies the resulting new semantic policy and that its observation differs from the old pin. The old relay is revoked; no automatic rollback or new relay starts. Independently observe and approve the actual successor generation (`observe-generation`), then start and bind the new relay, using a distinct private config. Do not retry on a consumed claim or re-enable old relay after an interrupted change. This is not a production firewall utility.

**On-link mediation:** the dedicated Docker internal bridge still has no default route. The only active-role destinations from gateway UID65532 are the exact host bridge IP at TCP19440 (existing `gateway-writer` passthrough to independently authenticated private writer TCP9440), TCP19443 (owner A relay) and TCP19444 (owner B relay). The owner relays must be separately root supervised, accept only the approved namespace/gateway UID, pin exactly one actual owner private IPv4 at TCP9443 per role, verify that target's custody/leaf identity, and pass TLS end-to-end; no generic CONNECT or HTTP termination. Configure the gateway endpoint to the actual host relay IP and role port. The server certificate must cover that literal relay IP and remain the independently pinned owner leaf with existing TLS CA and client-auth verification; do not disable hostname or leaf validation to make mediation work. Owner relay installation, certificate provisioning and actual reachability are still external to this stock-policy transition. No outcome is inferred from a permitted port. If the gateway's active mode only calls the already supported writer, omit owner routes. An ingress mediator, when qualified, must originate from the exact host bridge IP and forward only to the private ingress TCP8443; its accepted replies are scoped to UID65531, reply-direction established state and source port 8443 on that same on-link address. External webhook/runner metadata transport remains a separate installed requirement.

**Fresh bridge creation constraints:** for the proposed isolated disposable network, the Docker bridge creation specification is `--driver bridge --internal --ipv6=false --subnet <exact-site-prefix> --gateway <exact-host-bridge-IP> --label capacity.disposable-stock-egress=true` with no driver options, `--attachable`, custom IPAM driver/options, IP range, auxiliary addresses, or ingress flag. Do not reuse an existing unlabeled bridge. Docker's actual network inspect must have `Options={}` (or absent/empty), `IPAM.Driver=default`, one exact subnet+gateway, `Internal=true`, `EnableIPv6=false`, scope local and no other member; otherwise the preflight refuses. This has been source-tested against synthetic Docker inspect data, not an actual creation. A created-but-not-started stock container must request the exact peer IP and DNS fixed to 127.0.0.1, then successfully pass the read-only network preflight before boot. The stock-only policy is commissioned and observed first. Do not enable active gateway config before the independently approved same-generation policy transition and actual writer/owner relay/identity qualification.
