# Held pilot: same-boot post-terminal certificate recovery

This is a **pre-enable** recovery route for an independently fenced, never-used
DIR pair whose gateway successor and writer exclusion release have already
completed. It is not ordinary dormant renewal, reboot renewal, live writer
handover, production rotation, or recovery of a graph with any workload history.
[Original dormant renewal](dormant-dir-renewal.md), [reboot renewal](rebooted-dir-renewal.md)
and [gateway successor](../deploy/guarded-dir/GATEWAY_SUCCESSOR.md) retain their
original rules. Keep all plans, inventories, receipts and certificates private.
No procedure on this page is authorization to act on a host.

## Preflight and independent custody

1. Hold both pools disabled, both hosts and every dispatch/grant/queue ingress
   fenced, including webhook, broker, allocator and reconciliation paths.
   Stop the old writer and all alternative writers under separately reviewed
   physical isolation before an offline transition. Observe actual process
   and namespace absence, not merely a Docker running flag. A staged candidate
   gateway may be retained but stopped; the retired original never starts.
2. Independently verify a sole canonical active ledger and identity, immutable
   first birth seals, original activation, completed gateway successor (including
   observation recovery if used) and exact completed exclusion lock release.
   Record original and current generation, audit head, reconciliation epoch/nonce
   and policy revision. Take a consistent backup with independent identity,
   checkpoint and immutable source/stock evidence. Verify original physical
   media, same host boot, retained Docker root and database device/inode, current
   canonical state, original container IDs and image/definition digests, empty
   custody/owner/storage/handoff records, complete queue/archive history,
   zero workload/registration/reservation/grant/retirement/unknown-operation
   effects. An attempted-but-incomplete reconciliation is not successful
   readiness; preserve its original epoch, nonce and audit suffix, do not reset.
3. Review every historical pending/effect/terminal receipt. A missing signed
   predecessor, unresolved effect, active lock, ambiguous custody, changed
   identity, prior enable or actual workload history must hold. Persist all
   historical evidence byte-for-byte. Do not replay original gateway
   replacement, release, initial stock transition, activation or first birth.
4. The original gateway reviewer and independent offline fence authority
   must authenticate the exact same reviewed transition. The authority's
   existing independently held anchor(s) and the prior platform/fence
   protections must be independently verified outside the writer restore
   domain. Never issue approvals, new authority or a certificate from the
   request operator's own unverified assertion. Do not copy private keys.

## Complete role certificate inventory

Prepare the complete private native renewal package as described in the
[dormant renewal guide](dormant-dir-renewal.md#prepare-the-private-package).
Native minimum for two original pools is 20 unique logical TLS leaf identities.
For each, record original and new leaf DER and SPKI, issuer DER and SPKI,
validity, strict scope/EKU/SANs, independently observed original and actual
installed config snapshots, and every reference/destination. Deduplicate copies
of the same original leaf under its single existing role; do not duplicate it
under an external alias or reuse a key between roles. Include unchanged roles
and all issuer identities.

| Native role | Original evidence |
| --- | --- |
| writer, gateway, allocator, operator | Exact original writer authority and activation leaf pins; gateway/allocator here mean clients of the writer, not managed-stock gateway server. |
| birth/POOL, owner-client/POOL, owner-server/POOL, provider/POOL | Original two birth scopes, first host seals, writer activation and stock provider scope. Each provider/POOL is the original writer-authorized provider client leaf. Verify its exact DER and configured pin; a separately staged managed-stock provider client may differ from the historical sealed stock client and must then have its own transport identity. |
| guardian/POOL, custody/POOL, observer/POOL, reader/POOL | Independently reviewed existing per-host server/client certificates, respective actual configuration and commissioning/inventory evidence; observer is commissioning client, reader is physical inventory client. |

For external-only roles, assemble an exact, closed inventory from independently
measured original deployed and approved-held configurations, explicit native
services, host files, and sealed stock inputs. The minimum list above is not
proof of transport completeness. Include all actual distinct certificates
represented by the following classes; one certificate copied to several
positions is one identity with multiple independently reviewed references.
Use native external aliases (`external-client/NAME` or `external-server/NAME`)
only for transport identities, never to give a new ledger principal access.

* Each lane's keeper/anchor, custody lease and reader, custodian owner, owner
  capsule, fence owner and readers (writer, exclusion and egress), exclusion
  authority and its owner client, intake server and owner/reader/commissioner,
  egress continuity server and its intake/writer readers, relay and stock-reader
  roles, native lane commissioning/inventory servers if distinct, and all
  actual writer/provider/host peers. Include mediation CAs separately as
  trust issuers; they are not service leaves and cannot be reclassified as one.
  Review the installed topology, not just the example config templates.
* The two retained stock maintenance clients:
  `external-client/stock-maintenance-<ProviderName>`.
  Their corresponding historical sealed stock clients are only the already
  enrolled `provider/POOL` if their exact DER and original authorization match.
  When stock facade clients and sealed clients differ, enumerate both without
  inventing equivalence or duplicating an identical certificate. The separately
  retained gateway TLS server leaf uses
  `external-server/managed-gateway-stock`. Include managed-stock facade server,
  reader/observer clients, all actual mTLS ingress/relay peers and any separate
  GitHub-reader client identity. The managed-source server SPKI pin remains
  unchanged only when its original service key and approved scope remain exact.
* For the independent metadata/callback/webhook routes use actual historical
  distinct DER groups. If metadata and callback shared a certificate, use
  `external-server/managed-route-metadata-callback` once; if distinct, use
  distinct aliases for metadata and callback. Use
  `external-server/managed-route-webhook` for its separate certificate when
  applicable. Retain a valid unchanged certificate only with the same leaf and
  trust evidence. The narrowly typed public fullchain below is the only exception
  to the existing direct self-signed issuer + leaf contract. An independently
  reviewed successor public fullchain may rotate intermediates only under
  the unchanged historical trust root and exact leaf key/SAN. All other
  different or changed chain shapes remain held. Never invent an issuer.
* Stock's own `api-cert.pem` is a separate stock TLS trust anchor; the
  [stock native verifier](../internal/managedgarm/stock_tls_linux.go) uses its
  exact raw DER pin and normal verified chain at 127.0.0.1. Inspect its public
  certificate's actual expiry, self-signature, DER, SPKI and exact independently
  measured historic binding. If still valid through the planned window, retain
  this exact unchanged anchor. If expired or mismatched, **hold** until the
  specifically reviewed native stock-trust successor is implemented and
  independently qualified. It cannot be disguised as an ordinary two-certificate
  role chain.

### Independently measured role manifest

A signed set of role labels is insufficient proof of coverage. Before staging,
independently enumerate actual certificate and trust references in each host's
installed native service configurations, held (not yet installed) recipes,
retained sealed stock inputs and the physical relay's active and pending
configurations. Walk structured certificate/CA fields deliberately, never
private-key fields or unrelated credentials. Report unknown or absent paths
rather than manufacturing files. For each entry record the authenticated
host/boot and source config identity/digest, exact field and absolute target
path, old DER/SPKI and issuer identity, expected role/direction, reviewed
successor reference and DER, expiry, and every copy or consumer. Deduplicate
by old DER **across both VMs and the physical relay**, retaining all source
references. Distinct DERs need independent identities even if subjects or
basenames match. Validate historical peer-specific pin and scope separately
from any leaf's public signature. An actual site can have many more roles than
the 20-role native minimum; for instance, a two-host inventory can contain
tens of distinct reader, custody, keeper, proof, relay, fence, intake and
commissioning identities. Do not omit these from the independently reviewed
closure.

Bind the exact role-to-old-DER map as `post_terminal_role_roster` in the
native config and bind the full role/config reference closure against the
same independently reviewed plan/witness. Measure source membership as well as paths: every manifest reference must
resolve to an exact host identity, original source JSON byte SHA-256, and a
structured field path (for example a JSON Pointer including any array index)
whose source value equals the recorded certificate/CA/peer pin reference.
Compare against an independent inventory of every relevant installed and
approved-held source JSON and every applicable reference in those files; both
directions must match. Read prior and approved successor values from the exact
native source, not a supplied projection or reconstructed JSON. Verify that
every named DER is represented by actual source membership and that each
reference is present in the role/authority, trust-anchor, or unchanged-trust
set; reject extras, gaps, duplicate references and ambiguous aliases. The
native config's role digest is not a substitute for this independently
authenticated source closure.

A user-supplied optional external
role is not proof that a role is authorized or that other roles are absent.
Review each added alias against the measured source; reject any missing
consumer, role, file, unverified held recipe, unknown trust-chain shape or
inconsistent duplicate. Keep this private site evidence out of the repository.
If this inventory is not complete, native renewal remains held even when all
supplied role entries individually validate.

Every role file must use the exact original namespace, subject, issuer domain,
EKUs, SANs, service public key, permissions and routes. Native renewal rejects
new or reused identities, changed scope, incomplete minimum roles and
conflicting issuer domains. Use the original independent CAs and service keys
where supported, with original key custody intact. If a CA or key is missing,
hold; do not invent an identity, merge issuer domains or relax trust. Ordinary
rewritten DER fields do not constitute authorization to change a signed
historical receipt. Enumerate all external roles explicitly and compare the
proposed role/config set against the independent original site inventory
before any signature. Reject omitted, invented, missing or ambiguous roles,
stale DER, unknown config paths, duplicate key identities and old-to-new
authorization scope changes.

The pre-enable gateway configuration may be **absent by design**. Do not
fabricate an old installed gateway JSON to pass role-file validation. A
genuine retained, previously measured approved-held recipe is distinguishable
from an installed file; a missing original needs the explicitly reviewed
absence/staged-intent path, not an unrelated predecessor. Keep gateway
installation held until its independent new-generation commissioning gate.

### A genuinely absent native gateway

Use the ordinary previous/installed gateway snapshot path whenever a native
configuration actually existed. For the held-only pre-enable state, the
optional `post_terminal_held_gateway` config contains `review` (the original
independent reviewer's signed `held-gateway-review/v2` (legacy v1 also supported)) and
`prior_review_packet` (the exact prospective packet). This exception is not
an installation or service-start operation. Do not reconstruct an old
`active_tier1_writer` object.

Independently observe the actual B host and boot, retained controller-config
directory identity and ownership, actual absence of `gateway.json`, and
a complete native-gateway service, process and socket inventory. The review
binds hash/identity of the authentic previously held plan and prospective-only
packet, prior native writer proof, the three complete inventories, the staged
generation-2 config, all actual role references, and the measured fixed
sealed stock receipt/certificates. A prospective packet alone is not signed
authority. The actual reviewer must review the site and retain the measurement
outputs; an empty caller-authored list is not evidence. The native ledger
rechecks same boot, exact directory device/inode/UID/GID/mode, no installed
config or native gateway process on plan and apply.

For this specific branch only:

* `installed_files.gateway.previous` is the authentic held recipe, with its
  explicit missing-activation fields and original writer/allocator/gateway/
  operator leaves, two pools/provider scopes, resource/image policies, and
  allocator/test repository scope. `installed` is the actual **separately
  staged** generation-2 native configuration; do not install it in
  controller-config yet. Preserve original managed-stock **server SPKI**,
  exact original direct writer endpoint and original pool and allocator policy.
  Review `original_writer_endpoint` against the measured original writer
  `listen`, `writer_relay_endpoint` as the exact distinct private IPv4:19440
  commissioned relay URL, and `writer_relay_tls_server_name` as the original
  direct private writer IP, never disabling hostname verification. The exact
  relay is checked against the separately commissioned managed relay binding.
  `installed_files.central-held` must reference the same original immutable
  custody manifest bytes on both sides; its signed role-source fields still
  identify the original DER/path and separate successor certs are checked.
  Keep the separately held gateway-stock-reader client identity distinct.
  It is measured via actual held central-service TLS configuration.
  Only for this independently reviewed, originally held central host, the
  exact historical `allocator`, `operator`, and
  `external-client/gateway-stock-reader` leaf and issuer rows may fulfill a
  missing role-specific installed_files pair using `central-held`. Each
  requires both exact role-specific pointers in that unchanged signed
  snapshot, the original public certificate/issuer DER, recorded leaf SPKI
  and SSL-client purpose, and the matching reviewed source host. A supplied
  incomplete role pair is not an omission. Writer, gateway and all other
  required role-file gates remain unchanged.
  The single retained historical `external-server/managed-route-metadata-callback`
  may likewise omit a duplicate own role-file pair only when the already
  typed physical ingress anchor and public webhook share the very same
  previous/staged paths, the signed source rows cite the exact unchanged
  private certificate and CA fields, and native pins prove the retained issuer
  DER and exact old/new leaf. If the remaining private callback lifetime
  cannot cover the reviewed horizon, a still-valid leaf may renew under its
  exact original issuer/key/scope. The actual physical readback of a renewed
  callback also requires the exact configured leaf and issuer files and a
  normal pinned TLS-only handshake against the existing private listener.
  The specialized ingress trust recipe still verifies the authorized
  StockCertificate, StockFingerprint and ExpiresAt transition and rejects
  changes to any other field.
* `installed_files.sealed-stock-gateway.previous` is the actual root private
  `supervisor-admin/initial-provider-transition-intent.json` under that
  deployment, and `installed` has the exact same bytes. The review records
  the exact fixed-stage public gateway certificate and a measured original
  sealed provider CA path, device/inode/UID/GID, and public PEM SHA256. The
  role `external-server/managed-gateway-stock` uses one leaf and one issuer
  role-source row with `reference: "sealed-gateway-pin"`,
  `snapshot_alias: "sealed-stock-gateway"`, and
  `config_field: "/Stage/GatewayServerLeafSHA256"`; each row names its
  original actual public PEM path and DER. This exact typed seal reference
  is the only non-path reference in the held-mode exception; the server
  leaf, provider and maintenance leaves, and their CAs remain unchanged.
  Other roles still require genuine source paths. Use private root-owned
  public copies for the ordinary cert loader while retaining independently
  measured original file identity; the sealed-source verifier checks actual
  original mode/UID/inode and public DER against those copies.
* Specify all eight actual future TLS public references (gateway client,
  allocator client, stock reader client and gateway server, leaf and issuer),
  with JSON fields, exact `/run/controlplane/config/` destination paths,
  role identities, and root-private staged public PEM paths. No private key
  file is read for this review. The new gateway is restricted to the original
  writer-only loopback endpoints, paired scopes and managed proxy. The future
  managed supervisor checks exact reviewed gateway config bytes, retained
  directory identity, and every installed actual public leaf/issuer pin
  before continuing the separately authorized gateway commissioning. The
  waiting managed gateway can begin reading its configuration immediately
  on appearance; this subsequent supervisor check is not a pre-launch check.
  Therefore, keep `gateway.json` absent and the service/listener stopped
  until the exact native renewal receipt is committed and independently
  sealed, and until an independent operator verifies the staged config digest,
  actual destination directory identity and installed public certificate DERs
  against the signed review. Stage all TLS files first. Only as a separate
  approved operation, atomically publish the exact verified config with
  no-overwrite semantics (never a replacing rename), then perform the managed
  supervisor readback. A mismatch, premature presence or uncertain outcome
  holds the stage; do not publish or retry blindly.
* On the original independent authority workstation, stage private
  `post-terminal-prior-writer.json` (exact prior proof object), the four
  exact public-evidence JSON snapshots named
  `held-gateway-original-plan.json`, `held-gateway-prior-review-packet.json`,
  `held-gateway-staged-config.json`, `held-gateway-sealed-stock-receipt.json`,
  the actual measurement outputs
  `held-gateway-unit-inventory.txt`, `held-gateway-process-inventory.txt`,
  `held-gateway-socket-inventory.txt` and
  `held-gateway-role-sources.json` (exact role-source array).
  Use the explicit `version: held-gateway-review/v2` in a freshly measured unsigned review.
  Run `signroutes post-terminal-held-gateway-review private-key.pem unsigned-review.json`.
  The signer verifies the original reviewer identity and exact actual evidence
  hashes, emits a new `post-terminal-held-gateway-reviewed.json`, and never
  modifies the old proof. The reviewer must inspect all actual inventory
  outputs before signing; file hashes alone do not prove their provenance.
  Feed that signed review into the native renewal config and retain all
  evidence. A v2 review is valid for at most 60 minutes at native witness time;
  v1 retains its original 15-minute limit. Do not relabel old signed reviews.
  **separate from** the existing 30-second live fence/stock/host witness.
  Both original reviewer and distinct fence authority still sign the final
  complete native renewal plan. Any evidence change, expiry, present
  gateway, or uncertain historical/custody role holds.



### The two self-signed GitHub demand transport objects

For the independently measured Mumbai host-a/host-b native provisioners,
`demand_garm.github.tls.certificate` is a required local key-pair object
even though it is not a GitHub-issued identity or issuer. The API uses
normal `https://api.github.com` hostname/public trust verification and
the separately scoped bearer reference. Do not treat its self-signed
CA:true client-only object as a trusted issuer or infer GitHub mTLS.

Use `post_terminal_github_transport` with exactly two entries, each
`pool`, `host`, `snapshot_alias`, `previous_config`,
`installed_config`, `previous_leaf`, `installed_leaf`,
`previous_trust_bundle`, and `installed_trust_bundle`. They are private
owner-only paths to exact public certificate/configuration snapshots,
never token or private key contents. Each snapshot alias must be present
in `installed_files` with the same exact config paths. The typed plan
carries the original and proposed public bytes, so both independent
signers can check the same lane scope, original bearer reference and
repository allowlist, identical local key SPKI, exact encoded subject,
issuer and extensions, CA:true critical basic constraints, client-only EKU,
self-signature, renewed lifetime, and the same original public trust-bank
bytes on both hosts. The normal HTTPS verification is unchanged. Legacy
public roots in the unchanged trust bank are not granted new roles.

Include two dedicated `post_terminal_role_sources` rows per lane with
`role: "github-transport/POOL"`, the exact measured `source` host,
`snapshot_alias` and original config byte digest. Use `kind: "leaf"`,
`config_field: "/demand_garm/github/tls/certificate"` and exact original
DER digest for the self-signed object. Use `kind: "public-trust"`,
`config_field: "/demand_garm/github/tls/ca"`, empty
`previous_der_sha256` and `previous_bundle_sha256` for the actual
original raw PEM bundle bytes. Both references name exact original
certificate paths. Keep this typed pair out of ordinary CA-issued
`certificates` and `post_terminal_role_roster`: it has no independent
issuer or writer authority. Ordinary role rows and native config
equivalence still apply to all other identities.

After the independent approval of the exact plan, the host's permanent
renewal marker, and actual installed files, run on each enrolled host
as the existing unprivileged lane file owner:
`capacity-dir-lane-provisioner check-renewal-github post-terminal-renewal-plan.json POOL`.
It verifies the original boot, independent exact host approval, and actual
installed configuration, public PEM and trust-bank bytes without touching
the token, private key, network, service or ledger. Retain that independent
readback before the final dual-signature witness. A mismatch remains held;
do not enable or run the provisioner merely to test these credentials.


## Stock seal and route generations

The original initial provider transition recorded four separate stock and
maintenance TLS leaf pins, the gateway server pin and the immutable measured
provider tree. Native source
[initial provider installation](../internal/managedgarm/initial_provider_install_linux.go)
defines the exact base file set (garm.toml, api-cert.pem, api-key.pem),
two provider JSONs and four ca/cert/key triples. The original stage files
are fs-verity protected. The
[retained media check](../internal/managedgarm/retained_media_linux.go) binds
the historical original base digest/inodes and stock database identity, and
[enrolled continuation](../internal/managedgarm/enrolled_controller_linux.go)
checks the running /etc/garm mount, the retained config set, exact container
definitions and executable against that measured seal.

Preserve the exact historical sealed stock map, including the valid
self-signed stock API anchor and valid sealed maintenance/client/gateway TLS
identities, wherever they outlast the reviewed window and their original
consumer and pin match. A new admission generation is not by itself a reason
to rotate immutable stock files. Bind the canonical measured map with
`post_terminal_managed_evidence_sha256`. If one of these *sealed* roles
actually requires rotation, neither changing a PEM in place nor changing
Docker's stored definition recovers the generation; hold for explicit
native stock-seal successor qualification. No archive/exchange is necessary
when all original sealed bytes are valid and unchanged.

The physical relay may have a **separate upstream stock ingress trust
anchor**, independently measured in the original relay configuration fields
`StockCertificate`, `StockFingerprint`, and `Upstream`. Its identity is
not the sealed stock API server certificate and must not be inferred from
that certificate. If this self-signed anchor has expired, preserve the
historical exact DER and immutable prior relay config; require a separately
reviewed native same-key trust successor preserving subject, SAN, EKU, basic
constraints and approved endpoint, validating self-signature and future
lifetime, and binding old/new DER, exact original and successor relay config
and fresh measured leaf served by the original ingress peer. Do not pass an
expired self-signed CA as an ordinary issuer-separated leaf, relax certificate
verification or change the sealed API anchor. Keep old and new explicit
fingerprints, and use the native successor mode to install a private new
relay config only after independently confirmed physical exclusion;
read back the exact new configuration and route peer before accepting it.
### Physical parent observation and portable review

The pilot's external relay process and root-owned relay configuration may
live on the physical parent while the managed supervisor runs inside VM B.
Do not ask the B supervisor to open the parent's `/proc` or local files, and
do not treat a pathname/hash supplied by B as independent measurement of the
physical process. Never add a writable cross-host mount or supervisor
privilege escalation to obtain those observations.

Export the exact public, native signed renewal plan/applied receipt and
successor peer observation from the isolated B supervisor under the ordinary
independent custody boundary. Verify the native applied-transition root
markers, old/new config digests, trust DER/SPKI and validity horizon against
this public artifact; private signing keys and credential material remain
in their respective custody domains. On the physical parent use an
independently operated read-only observer to re-measure the real original
retained relay artifacts, exact root-owned original and installed JSON files
(including file identity and restrictive ownership/mode), native executable
and PID identity, original boot/generation, socket ownership and listener's
network namespace. Check the exact measured executable and command-line
configuration reference; reject a process that loaded a different config or
whose listener/peer is not the reviewed original one. Verify actual fresh
TLS to the original B ingress endpoint with the reviewed new exact DER and
same SPKI, chain/self-signature as applicable, validity and hostname/SAN
verification, and the same physical route. No write or job-dispatch probe is
needed.

Compare the separately signed old and installed config bytes and structured
values. The following fields must be identical: `Controller`,
`PublicListen`, `PrivateListen`, `PrivatePeers`, `Scopes` (including
each exact ID, Owner, Name and SecretFile reference), `Pending`, and
`Upstream`. All unrecognized changes fail closed. Permit only the specific
independently reviewed `StockCertificate` and `StockFingerprint` successor
and any separately signed same-role credential path change (never a change
of its authority/scope); keep unchanged valid public/private certificate,
CA and key references intact. Don't read, export, or hash key contents in
the portable observation. Compare the complete reference set and expiry
with the native applied receipt. Record exact old/current JSON digest,
measured process/boot/socket and actual TLS endpoint/DER/SPKI, UTC
observation time, controller/peer generation, signed native plan/receipt
identity and the effective execution lease horizon. The original
independently enrolled reviewer signs this observation in its established
trust domain, separately from the operator and fence authority. Transfer only
the signed public observation and its public evidence back to B. The B
supervisor must verify its exact signature, identity, time/freshness,
native applied root markers, pinned old/new digest and endpoint/pin against
its own retained evidence before accepting the route; do not accept a
self-asserted local JSON receipt as remote measurement.

### Append-only execution lease continuation

A short relay execution lease can expire even when all service certificates
remain valid, so distinguish that timer from TLS trust expiry. Preserve the
original native reviewed plan, old/new config hashes, signed physical
observation and prior lease records byte-for-byte. A later continuation can
advance only the exact `ExpiresAt` field, bounded strictly by the reviewed
native validity horizon, current certificate/CA expiry and the separately
approved operation window. No changes to certificate/key/CA references,
fingerprints, peer paths, endpoints, scopes, private/public listener
configuration, authority or the native plan/receipt are allowed in this
lease-only operation. Preserve the original TLS/config identity through
the signed predecessor digest; independently measure the candidate
config's exact new byte digest and structural equality of all fields except
`ExpiresAt`. Require the actual predecessor lease receipt and monotonic
expiry advancement, prevent replay/parallel successors, and preserve every
historical receipt append-only with previous and new hashes. If parent relay
restart/generation changes, require a new measured physical report with the
actual root-owned config/process/PID/socket/TLS and scope evidence, signed
by the independently enrolled original reviewer, and accepted by B through
the same native trust/freshness/pin verification. A lease-only report cannot
authorize changing trust pins, reopening pools, writer grants or job routes.

The intended split command interface is as follows; verify it against the
actual reviewed binary/source and reject absent or incompatible commands.
The command names do not establish installed qualification.

1. B retains the exact native applied root markers, native receipt and
   canonical prior Prospective proof. The fixed retained administration files
   are `supervisor-admin/native-post-terminal-renewal.json` and
   `supervisor-admin/native-post-terminal-prior-writer.json`. B first exports
   its actual enrolled observation and the portable, public native receipt.
2. On the physical parent run the reviewed read-only
   `capacity-managed-garm inspect-post-terminal-upstream-trust <input JSON>`.
   Its fields are `NativeReceipt` (portable receipt object), `Observation`
   (actual B enrolled report object), `PreviousConfig` (the historic
   pre-renewal JSON), `InitialConfig` (the exact first renewed config archive
   pinned by the native reviewed receipt), `InstalledConfig` (the actual
   running config; equal to initial or reviewed expiry-only successor), and
   `IngressPID` (the actual physical root process). Only the physical parent
   inspects its root-owned local files, executable, public/private listeners,
   socket owners and actual B TLS peer; the native B evidence is portable,
   not an invitation to access B's private filesystem.
3. Send only public proof to the isolated original reviewer. Under the
   original reviewer's existing independent custody,
   `signroutes post-terminal-upstream-observer <reviewer-key> <physical report>`
   reads the portable `native-post-terminal-renewal.json` and
   `enrolled-observation.json`, and emits
   `upstream-stock-ingress-evidence.sig`. No signing key is transferred.
   The original route reviewer uses the historical route evidence and
   current writer authority plus
   `controller-url-current-upstream-stock-ingress-evidence.json` and the
   matching `.sig` when performing the reviewed `signroutes enrolled`
   step.
4. B receives the exact signed report under
   `pilot-<planSHA>-upstream-stock-ingress-evidence.json` and matching
   `.sig` names. B validates the original reviewer signature and the
   current physical report's exact relation to its native markers, enrolled
   report, previous plan/receipt, current config hash and effective expiry.
   Keep the first native signed renewed config archived exactly forever.
   The continued route receipt records the current lease config hash/expiry
   and disallows expiry regression. Each later installed config is an
   immutable sibling with only `ExpiresAt` advanced monotonically within
   the native horizon and certificate validity, at most 24 hours from the
   current observation.

Do not assume any in-VM local inspector proves remote physical state. If
portable evidence verification, exact append-only lease handling or any
independently enrolled reviewer prerequisite is not implemented and tested,
keep this stage held.

A new on-disk trust file without a matching live measured peer is not proof.
If the actual upstream source, signer/key custody, retained peer generation,
or coherent native transition is unavailable, keep this recovery held.

This transition is separate from route acceptance. Retain the original
signed metadata/callback/webhook review as history. Collect fresh actual
TLS/SAN/DER, private-only metadata/callback, public HMAC-only webhook,
admin exclusion and original route identity evidence under the new process
generation and authorized renewed leaves. A retained old review is not current
route evidence, and no real webhook event/runner workload is needed here.

## Authorization, installation and readback

Use the native `dir-renewal --mode post-terminal-plan` and
`post-terminal-apply` in that order, with `--source`, `--identity-file` and
`--config`; apply also requires `--witness`. There is deliberately no
authorizable draft without actual staged role and ingress configuration.
The config must include the retained independently observed original
`post_terminal` ProspectivePilotProof (not a forged current RPC result),
`post_terminal_role_roster`, measured `post_terminal_managed_evidence_sha256`
and `post_terminal_valid_through`. Exact structured
`post_terminal_role_sources` rows identify role, kind (`leaf` or `issuer`),
source host/service, exact installed_files snapshot_alias, config_sha256,
config_field (JSON pointer), absolute certificate_path and previous_der_sha256.
A relative reference requires an explicit independently measured config_base_dir;
no traversal or inferred base. Native CLI strictly parses the exact old snapshot
and verifies the actual certificate path at that field, not only its digest. Every role must have matching leaf and issuer evidence;
each source config digest must match an exact old configuration snapshot in
the installation package. Both the original reviewer and independent fence
signatures bind these records and require actual inventory closure.

For the paired original held-gateway transition only, the three external-client
observer roles (exclusion, native-keeper reader, storage-keeper reader) on each
original host may refer to its immutable historical host-role-tls-held.json
manifest via reserved alias `host-held/<original pool UUID>` and
`reference: "host-held-observer"`. Supply both original hosts' exact complete
manifest bytes, unchanged as both previous and staged installed_files values;
do not rewrite recorded historical DER or SPKI. Each manifest requires the
exact role-specific leaf and issuer JSON pointers, prior leaf/issuer DER and
recorded leaf SPKI, and the signed source_boot_id and
source_host_identity_sha256 matching that host's original activated birth
scope. The fresh independently signed role-source census authenticates the
actual original host snapshot digests; the historical review did not include
these snapshot digests. No ordinary source may use the reserved alias or the
host identity metadata. This does not replace the certificate evidence or
any of the original native role-coverage and dual-signature requirements.

Provide the separate `post_terminal_trust_anchors` one-element entry
(`role: upstream-stock-ingress`) with exact measured private endpoint,
`ingress_executable_sha256`, old/new public PEM paths (`previous` and
`installed`), prior/current configured certificate paths and exact prior/current
config snapshot paths (`previous_config`, `installed_config`).
The same snapshots must be supplied as the
`external-trust/upstream-stock-ingress` installed_files role. Native checks the
old expired and new signed same-key self-signed certificate, exact previous
and installed config hashes, unchanged endpoint/controller/other fields,
and only the three explicit root substitutions
`StockCertificate`, `StockFingerprint`, and the bounded fresh
`ExpiresAt` (canonical UTC, maximum 24 hours). Keep the old recipe immutable.
The installed ingress binary hash is independently measured before signing
and checked against the fresh actual ingress process by managed review.
Choose a reviewed UTC horizon strictly beyond 24
hours through 30 days; all included new and unchanged leaf and CA expiries
must strictly outlast it. Preserve original and fence trust keys as
independent pre-enrolled authority, not as certificate service keys. Original
gateway reviewer signs the native post-terminal witness first and dedicated
offline fence authority signs the exact witness including that original
review signature. Native apply then requires fresh stock and actual physical
fence/read-only observations after the witness.

For the pre-plan independent stock-seal measurement use only the reviewed
`capacity-managed-garm inspect-post-terminal-managed-evidence <enrolled-plan.json>`
with the original exact retained candidate boundary, no post-terminal receipt
pin yet, and the four retained containers all stopped. It reads the retained
daemon socket; when an expired daemon needs restoration this is a separately
approved bounded daemon-only step, not authorization to start any container.
Prepare the actual read-only stock/host observation routes while every
mutating route, pool and grant remains independently fenced.

### Dedicated colocated dormant reader (held gateway)

The native held-gateway absence check applies to every visible local
`capacity-gateway` process, even a wait-only process. The ordinary managed
stock observer requires all three containers live. On a host where the
native ledger and retained stock Docker daemon share the PID namespace,
do not try to use the ordinary three-live stock facade or passthrough to
satisfy native apply. Stopping a gateway after its initial observation,
hiding it in another namespace, or substituting cached stock data is not
a valid workaround.

The separate `capacity-managed-garm inspect-post-terminal-dormant-reader`
and `serve-post-terminal-dormant-reader` commands are source-only facilities
for this precise retained post-terminal boundary. They do not start
containers, install files, run the future gateway, open a native writer,
authorize a floor, or enable jobs. Actual deployment and read-only route
commissioning require a separate independently reviewed operation.

Provide a root-private JSON recipe with:

* `enrolled`: the exact previously retained, no-enable
  EnrolledControllerPlan used by the all-stopped inspector (including the
  authenticated original successor and restart-from pins).
* `managed_evidence_sha256`: the independently measured value from
  `inspect-post-terminal-managed-evidence` while all four containers
  were stopped. It must still match the sealed stock files.
* `tls`: exact protected server certificate, private key and dedicated
  client-trust CA paths; `reader_leaf` is the DER SHA-256 of the one
  reviewed stock reader client. `server_spki_sha256`,
  `server_leaf_sha256`, and `trust_bundle_sha256` are exact server
  key, leaf DER and client CA file pins. Preserve the original stock
  reader origin and server SPKI; reissued leaf material must be the
  reviewed installation, never a replacement trust domain.
* `source_identity`: the original managed source identity from the
  two immutable birth scopes. The reader independently reconstructs it
  using the existing source domain, exact loopback origin, reviewed
  server SPKI, retained stock container ID and controller UUID.
* `expires_at`: canonical UTC RFC3339 expiry, no more than two hours
  from starting this temporary read-only stage. This does not extend
  either the held review or the owner permit.

Prepare and independently verify the existing exact retained stock and
ingress only, with both candidate and retired gateways still stopped,
original stock database mounted, exact original stock executable and
immutable config retained, original writer and all mutation/queue ingress
fenced, and both pools disabled. The existing stock-only network and
firewall must be re-measured in the new live namespace, without the
writer/owner/ingress peer exceptions. A fresh stock namespace does not
inherit the historical firewall. If the existing independently verified
stock-only firewall is not yet installed, use the separately approved
colocated boot-firewall protocol (without either expected pin in the
recipe):

* `capacity-managed-garm inspect-post-terminal-dormant-boot <recipe.json>`
  independently measures the actual complete *safe initial* ruleset on
  the exact fresh namespace. The returned boot digest has its own domain;
  it is not the later live-reader generation.
* Only after independent site review and explicit authorization for the
  bounded firewall installation, pin that exact boot digest as
  `expected_boot_ruleset_sha256` and run `capacity-managed-garm
  commission-post-terminal-dormant-firewall <recipe.json>`. It repeats
  the safe raw ruleset and exact retained topology measurements; it may
  install only the existing canonical stock-only rules program using
  the observed namespace FD. It checks the actual new firewall and
  unchanged topology before returning. Neither a caller-supplied script
  nor arbitrary namespace path is accepted. It never starts a container
  or listener, installs a gateway, enables a pool or resumes a writer.
* On an uncertain result, inspect the actual final policy; do not rerun
  commissioning with the old boot pin. Remove the boot pin from a new
  *reader recipe* (not from historical evidence), then use the separate
  live-reader inspection. The raw boot pin cannot authorize live
  serving and the live generation cannot authorize the mutation.

Neither measure proves remote ingress is fenced; the independent actual
fence review must establish those physical prerequisites. Prepare the
two separate host read-only commissioner and inventory routes, not the
Unix birth or writer service.

Inspect the actual generation with `capacity-managed-garm
inspect-post-terminal-dormant-reader <recipe.json>` (omit
`expected_generation`); the independent reviewer pins the returned digest
into that exact recipe before starting `serve-post-terminal-dormant-reader
<recipe.json>`. Do not use the generation for the ordinary three-live
facade, legacy relay, or later gateway activation. The distinct dormant
generation binds the actual stock/ingress PID and namespace, both stopped
gateway histories, original immutable record and config pins, measured
firewall and TLS identity. Same-boot Linux can recycle an nsfs inode after
its last reference is released. The dormant and explicitly pinned
post-terminal restart paths therefore prove every historical process
epoch absent (missing PID or a strictly newer kernel start tick at that
PID), with fresh current process generations and strict live shared
namespace measurements. Ambiguous, inaccessible or old live epochs hold.
A recycled namespace number does not authorize reusing a prior boot or
reader pin. Generic initial enrollment and ordinary successor rules remain
unchanged. The service opens only the existing stock
namespace mTLS loopback listener and its one literal loopback relay;
every relay connection (and idle/active connection checks) and upstream
read rechecks the same actual generation. Its only exposed route is
`GET /v1/managed/dormant-inventory`, and the private upstream session can
only authenticate the existing controller and read the complete raw
instance collection and exact two enrolled pool records. No general
management or mutation handler is installed. Any drift closes the
invocation, not an automatic restart or retarget.

The native recipe continues to use the existing
`https://127.0.0.1:9445` stock origin, exact reader credential and server
SPKI. Native `post-terminal-apply` still derives the same complete plan,
requires independent live fencing and installation approval, and rejects
stale, incomplete or wrong source/host/pool proofs. After the witness it
serially repeats both commissioner challenges, both physical reads and
the exact stock read, and commits within the existing 30-second and
owner-permit windows. Do not infer installed qualification from source
fixtures; measure actual per-read latency and finish the entire bounded
batch with margin, without weakening the freshness check. Native
stock-client response headers must arrive in under 10 seconds and the
entire stock request in under 15 seconds, within the complete 30-second
witness batch; obtain measured installed timings, not a fixture claim.
Each TLS request is bounded to one inventory read at a time. Full
historical source and stock DB proof is repeated before and after the
complete inventory; every intervening relay and private stock RPC check
freshly observes actual topology, listeners, custody, no-enable
journals, TLS public pins and live firewall, without cached live
observations.

Native `post-terminal-plan` outputs an envelope including `plan`,
`plan_sha256` and host reviews. Transfer only the exact decoded `plan` object
as a private `post-terminal-renewal-plan.json` to each isolated signing
workstation; compare the returned plan digest, never hash/rewrite the
historical source files. After the complete recipe, installation, host
reviews and exact evidence have been independently approved, publish the
no-overwrite plan floor through the actual custodian. Do not start the
30-second witnessed freshness timer while waiting for an external approval.
Prepare the native witness (exact plan digest, distinct verified fence and
empty queue receipt hashes, measured installation SHA, current observed UTC
Unix seconds) and execute the preapproved bounded batch:
`signroutes post-terminal-renewal-reviewer <original-reviewer-key> <witness.json>`
writes `post-terminal-renewal-reviewed-witness.json`. Transfer only that
reviewed witness to the separately controlled fence signer; there
`signroutes post-terminal-renewal-fence <fence-key> <reviewed-witness.json>`
writes `post-terminal-renewal-fenced-witness.json`. Transfer that exact signed
file back to the native ledger operator for `post-terminal-apply --witness`.
All fresh stock/host observations and the apply must fit the existing
30-second fence window. Keep original and fence keys separate and local to
their own authority.

Alternatively, for a separately approved **offline, exact-plan** recovery,
the owner may authorize the full native plan before the live observation:

1. Privately transfer the exact decoded plan (not a raw request, digest-only
   file or a projected plan) to the isolated owner. Independently review the
   full plan, its printed digest and the enrolled owner key. On the offline
   workstation, run
   `signroutes post-terminal-renewal-offline-approval <fence-key> post-terminal-renewal-plan.json`.
   This writes a new `post-terminal-renewal-owner-approval.json` containing
   only a domain-separated signed exact-plan permit, random nonce, issue
   time and expiry. A newly issued v2 permit is valid for at most 30 minutes
   (legacy v1 remains 15 minutes) and never
   beyond the held gateway review or certificate horizon. Both authorities
   must use accurate UTC. No keys are transferred and no network connection
   is needed by the owner. Copy only the new signed permit back over the
   approved private exchange before expiry. This permit is **not** a fence
   or a live-state observation.
2. Do not publish the exact existing one-way plan floor or begin the live
   witness until the permit and all reviewed installation resources are
   ready. Recheck the exact plan and approvals; a changed plan (including
   refreshed held review, changed audit head, scope, pin or generation)
   invalidates the permit and requires independent approval of a new plan.
   Never overwrite the floor or extend a held review to rescue an
   expired approval. A v2 owner permit cannot extend a v1 held review.
   New permits against v2 evidence are issued only when the entire 30-minute
   period remains within the signed held evidence and certificate horizon.
   Before transferring the plan, check the latest issuance deadline: the
   earlier of held `observed_unix + 1800` and
   `post_terminal_valid_through - 24 hours - 30 minutes`. Refresh the
   independently signed held evidence and derive a new exact plan if
   necessary, before publishing any immutable floor. The signer reports
   the bounded UTC evidence deadline rather than silently issuing a short
   permit. Historic v1 plans retain the original v1 permit behavior.
3. The original independent reviewer still independently measures the
   actual fence, empty queue and installation. Prepare the exact native
   witness with that current observation and the signed permit as its
   `post_terminal_offline_approval` object. Leave both
   `signature_hex` and `post_terminal_signature` empty for signing.
   Run `signroutes post-terminal-renewal-offline-reviewer <original-reviewer-key> <witness.json>`
   with the same exact native `post-terminal-renewal-plan.json` alongside
   it. This writes `post-terminal-renewal-offline-reviewed-witness.json`.
   The original reviewer's new signature binds the actual fresh witness
   and the *complete signed permit*. Do not use the legacy fence-signing
   mode on this witness; mixed protocols are refused.
4. Run the existing bounded native `post-terminal-apply --witness` with
   that signed witness and the reviewed config. The actual independent
   stock and host observations must still be after the signed observation
   and the apply must finish within the unchanged 30-second live window,
   before the owner permit or held review expires. The native transaction
   re-derives the exact plan, verifies both signer roles and all existing
   fences, and commits the sole original-to-successor generation with the
   permit retained in its immutable receipt. Exact root floor and new
   receipt seal checks are unchanged. Invalid, expired, uncertain or
   mismatched evidence holds; no repeat transition, enable or writer
   restart is authorized by this path.

### Irreversible approval-floor interruption (still held)

A host renewal review commits to `DIRRenewalPlan.Digest()`, including
the time-limited held-gateway review. The independently published host
floor and host successor record cannot be overwritten; the central plan
floor also fences old writer startup. Refreshing a held review after
expiry changes that same digest and both host reviews. The temporary
dormant reader does not implement recovery of a partial, expired floor.
Before opening a signing window, complete reversible staging, verify
the actual read-only paths and timing, prepare both exact host review
commands and independent custody, and inspect every permanent floor.
Do not publish them merely to test that a recipe works. Once a permanent
floor is published, any expiration or unknown result holds the whole
pair; preserve existing floor/receipt bytes and inspect actual state
before attempting further action.

A separate reviewed recovery protocol is required to safely continue the
*same immutable approved transition* after a partial host or central
floor or interrupted commit. It needs independent fresh approval and
actual observations without editing the old floor, replacing host seals,
altering the original plan digest, replaying expiry, or permitting an
old writer to serve. It must distinguish absent, identical and conflicting
host/central receipts and readback after commit. Until qualified, this
remains fail-closed, not an alternative apply path.

### Distinct same-plan continuation after an expired partial approval

This is a held recovery protocol for the **exact previously approved
post-terminal offline plan only**, not a new approval for a modified plan.
Do not begin it if no permanent marker was published: obtain a new normal
plan instead. Do not use it for legacy direct-signature plans, conflicting
markers, an already committed native receipt, changed original ledger/head,
newly altered role pins, rebooted hosts, or an insufficient certificate
horizon. Those require the separately reviewed recovery workflow. The
procedure does not authorize any host action or enablement.

If an interrupted bound expires after a host or central approval floor,
the full original plan digest is still the only allowed transition.
The native host review digest commits to that plan digest (including the
original held review timestamp); a fresh held review would normally change
it. Keep the original exact `post-terminal-renewal-plan.json` and the
historically valid, now expired owner approval. Both are required for
continuation. Never replace a floor or an original successor journal.
Do not reuse the expired permit as live authorization.

1. Keep the old writer, gateway and every mutation/queue ingress physically
   fenced. Read existing central native receipt first; if committed, verify
   its exact receipt and complete only independently approved seal/readback.
   On either original host run the new **read-only**
   `capacity-dir-lane-birth renew-commission-status <reviewed-config> <original-host-review.json>`.
   It locks and re-reads the original durable seal, reservation and handoff
   emptiness, matching immutable floor and successor, current host/boot,
   and emits the typed classification with observed UTC, original host
   review digest and actual markers (empty or exact original matching).
   Unknown/mismatched or missing-original records hold; no mutation occurs.
2. Independently re-observe the original held B gateway and obtain the
   normal original reviewer's signed current held-gateway review including
   actual unit/process/socket inventories. It may change only the three
   inventory hashes, observation timestamp and reviewer signature; all
   historical, role, config, path, directory and boot identities remain
   exactly the same. Use this current review in the otherwise identical
   native renewal config. Run
   `capacity-ledger dir-renewal --mode post-terminal-continuation-plan
   --source <original-ledger> --identity-file <original-identity>
   --config <same-config-with-fresh-held-review> --original-plan
   <immutable-original-plan>`.
   This re-derives actual current native state, proves byte-exact equality
   after substituting **only** the fresh held observation, and returns the
   immutable original plan/host reviews and central floor classification.
   No alternative refreshed plan digest is authorized and no floor is
   created. The actual current audit head, prior suffix, native lineage,
   installation digest, trust pins, scopes and roles must all match.
3. The original reviewer prepares the typed
   `post-terminal-continuation-review/v2` over the exact immutable plan
   digest, historically valid expired initial owner permit, signed fresh
   held review, actual central floor classification (empty or original
   digest), both ordered host classifications (only empty or exact original
   review digest) and actual independently acquired evidence hash. At least
   one irreversible original floor must exist. Use the fixed private
   `post-terminal-continuation-site-evidence.json` containing actual site,
   native preflight, fence and marker observations, and exact native
   `post-terminal-continuation-host-<poolUUID>.json` status output for
   each pool; the signer checks hashes and typed host fields and times.
   The actual preflight host artifacts still must be at most 15 minutes old
   at signing; the signed v2 continuation review and fresh held evidence have bounded
   60-minute validity to accommodate a full 30-minute owner permit.
   The earlier review/evidence deadline and certificate horizon still apply.
   If fewer than 30 minutes remain, sign a fresh independently reviewed
   classification instead of issuing a short permit. Legacy v1 reviews and permits retain 15 minutes.
   A newly observed v2 held review may be used for exact same-plan recovery
   of a historical v1 plan; the original plan and floors remain unchanged.
   From the isolated original reviewer workstation, with the immutable
   original plan alongside it, run
   `signroutes post-terminal-continuation-review <reviewer-key.pem> <unsigned-review.json>`.
   This exclusively creates `post-terminal-continuation-review.json`.
4. The independent owner reviews the same original plan and the fresh
   signed review. On their isolated signer execute
   `signroutes post-terminal-continuation-approval <owner-key.pem>
   post-terminal-continuation-review.json`. This produces a new distinct
   exact-plan continuation permit `post-terminal-continuation-permit.json`
   bound to the fresh signed review, nonce, short expiry and same certificate
   horizon. The old permit validates only at its actual historical issue,
   not now. A refreshed continuation review never changes the original plan
   or original host reviews. Do not mix legacy signatures or previous
   owner approvals with this new witness domain.
5. Only after complete independent review, valid new owner permit and
   actual staged routes ready, complete absent matching host floor/journal
   operations using the **original** host review digest and existing
   renew-commission readback/apply commands. If already installed, verify
   exact same digest, never overwrite. Publish missing central floor only
   with exact original plan digest. If already present, it must match.
   With any uncertain result re-read state; do not replay a mutation.
6. The original reviewer independently re-reads both actual installed
   host successor states, exact matching central floor, actual old-writer
   fence, empty queue and installation. Prepare the normal live witness
   (same original plan digest, distinct fence and queue evidence hashes,
   exact installation hash, fresh observed time) with the
   `post_terminal_continuation` object containing signed review, signed
   new permit, both final matching host states and exact central floor.
   `signature_hex` and `post_terminal_signature` must initially be empty;
   no legacy offline permit object/post-barrier is allowed. Fixed actual
   native status files are
   `post-terminal-continuation-final-host-<poolUUID>.json` and distinct
   retained evidence files
   `post-terminal-continuation-final-fence-receipt.json`,
   `post-terminal-continuation-final-empty-queue-receipt.json`.
   Their SHA-256 and typed current status must match the witness; final
   evidence is newly acquired after the new permit, not the preflight
   observation. Run
   `signroutes post-terminal-continuation-witness <reviewer-key.pem>
   <unsigned-witness.json>`; it writes
   `post-terminal-continuation-reviewed-witness.json`.
7. The preapproved native bounded operation is
   `capacity-ledger dir-renewal --mode post-terminal-continuation-apply
   --source <original-ledger> --identity-file <original-identity>
   --config <same-config-with-fresh-held-review> --original-plan
   <immutable-original-plan> --witness <reviewed-witness>`.
   Native verification requires the independently signed current witness,
   new owner permit, original plan and real exact central floor. It
   re-derives the exact native original plan using current proof once more
   inside the atomic transaction, checks both physical host and stock
   observations are after the witness, and commits the immutable original
   plan with the new continuation evidence, not the refreshed held review
   as a substitute plan. The existing 30-second live freshness, held
   review/permit expiry, certificate horizon, unchanged one-shot native
   handover and independently sealed receipt all remain mandatory.
8. Check actual native readback on any uncertain outcome before another
   attempt. If already committed, inspect and independently seal the exact
   original receipt as usual; there is no second generation transition.
   If still gen1 with exact matching partial floors and no committed
   receipt, a later continuation requires a newly signed actual review and
   new owner permit for the **same** original plan. If the native current
   derivation no longer equals it, or any marker, role, certificate or
   original ledger identity changed, hold for the separate reviewed
   recovery workflow. No automatic reauthorization, deployment or restart.

The continuation signer validates typed evidence and cryptographic
custody; it does not independently contact the hosts. The reviewer's actual
site observation and native current checks remain separate, mandatory
trust boundaries. Do not infer installed qualification from fixtures.

The legacy direct dual-signature path remains available and retains its
original signing domains and unchanged receipt encoding. The short offline
permit only changes which data the owner signs; it does not substitute the
owner's approval for a fresh independent reviewer observation. It is not
routine or per-job signing, and a long-lived authorization across refreshed
plans remains separate from this deliberately narrow recovery protocol.

After successful native readback publish the exact
receipt digest as the one-way sealed marker under independently controlled
root custody; do not start new writer on an unsealed receipt. If the
required independent authorities cannot complete the prepared bounded batch,
hold and obtain fresh evidence rather than bypassing time checks.

The explicit post-terminal private evidence limit is 4 MiB including JSON
framing; legacy gateway RPC and unrelated private evidence limits stay 1 MiB.
The larger bounded input is for the duplicated historical/current audit
prefix and actual complete role census, not for arbitrary unbounded data.

The approved native post-terminal renewal mode must produce an exact plan,
reviewed original offline WAL proof and canonical role/certificate/config
mapping, and verify both independent fence and original gateway-review
authority. The witness must bind the exact former terminal successor and
lock release, audit prefix, paused state, zero-work history, unchanged
scope and reviewed new generation. Publish original independently controlled
root-only no-overwrite plan/host approval records; install only the reviewed
successor credentials/configs after the fence. Never overwrite a historical
sealed receipt, update the original authority/pause claims in place, restart
the old writer or proceed without the valid fresh proof. Respect the
native host commissioning one-shot successor and independent stock-seal
generation gates. Use the approved mode's exact host readback and live
read-only, disabled-pair observations; no work/enable routes. If a mutation
result is lost, inspect native readback before any retry.

Verify the committed original-to-new authority and certificate-generation
mapping, unchanged ledger identity, retained original audit/receipt chain,
the new effective activation, exact native paused proof and independent seal. B supervisor must read and validate the real root-owned
fixed native records: /etc/garm-tier1-fence-ed25519, the no-overwrite
/etc/garm-tier1-renewal-<lineage> plan floor and
/etc/garm-tier1-sealed-<lineage> exact receipt. A portable signed receipt is not
proof of native commit without those records.

The physical ingress process is on the physical host, not in the B VM
supervisor namespace. Do not try to inspect its PID from B or copy the B
private administration directory to the physical host. The physical
read-only inspector receives only the necessary verified public proof and
exact historical/current config references; a fresh actual physical process,
TLS and route observation is signed by the already independently enrolled
original reviewer, distinct from the native fence key. B independently
checks the exact signed report and bounded freshness against its own
native applied receipt, fresh measured B process generation and route
identity. No unsigned cross-host metadata can authorize continuation.

No network listener for ordinary job admission, pool enable or grant resume
is authorized. The restarted successor and all current role endpoints must
fail closed against stale keys/pins; independent fresh new-generation proof
and stock/route readback must precede any later separately approved live
pilot. Missing role proof, unsupported trust-chain shapes, unavailable
independent custody or missing retained predecessor keep the recovery held.
Source and fixtures alone are not installed qualification.

## Prevent repeated expiry

Before a bounded commissioning stage, compute the earliest expiry of every
retained and renewed leaf and issuer, including the stock anchor and any
approved-held transport about to become active. Require it to outlast the
entire independently approved operation, expected review/signature/recovery
window and explicit contingency margin; do not choose a certificate lifetime
equal to the two-hour daemon runtime. If coverage is incomplete, earliest
expiry insufficient, or the validity evidence is stale, hold before starting
the timer.

Use the native signed certificate-health inventory and isolated expiry timer
from the [existing guide](dormant-dir-renewal.md#optional-signed-certificate-coverage).
A daily warning is insufficient as the only safeguard for short-lived pilot
certificates: check before every stage and schedule planned renewal well ahead
of expiry (for example, at least 24 hours for a multi-day pilot). The signed
inventory's complete role set, issuer set and freshness must be independently
reviewed. The monitor observes and warns only; automatic issuance or pin
changes remain out of scope.

Production requires a separate durable rotation design for used/live hosts,
including bounded predecessor overlap, verified handover and revocation,
trust-store rollovers, recovery without current mTLS, and automatic
operator-visible warnings. This narrow never-used, pre-enable recovery is not
that design and must never be used to claim production readiness.

### Historical public webhook chain and separately reviewed successor

Only the exact original public webhook alias can use
`post_terminal_public_webhook` in the native certificate package.
This is same-route key continuity, not public root or private CA rotation.

* Stage private (0600) copies of the exact original successor receipt,
  original signed controller URL review, raw original review signature,
  webhook reachability evidence, signed CA bundle, and historical webhook
  certificate bundle. Set the corresponding `original_successor_receipt`,
  `original_route_review`, `original_route_signature`,
  `original_webhook_evidence`, `original_route_ca_bundle`, and
  `original_route_certificate` path fields.
* The previous certificate copy must be byte-identical to that original
  bundle. If it covers the required lifetime horizon, the installed copy can
  remain byte-identical and the existing signed format is unchanged. Otherwise
  retain the exact historical copy and stage the genuinely CA-issued successor
  fullchain as the installed certificate copy. Obtain the new certificate using
  the existing authorized CA process (same key and exact SAN); never reissue
  from a private/ambient CA or falsify the old observation.
  The previous/installed CA copies must contain exactly
  the same one self-signed public trust root, already present in that
  historically signed CA bundle. Set `source_host`, `source_certificate_path`
  (the exact historical and current physical ingress `PublicCertificate`),
  and `system_trust_root_path` (the real regular root-owned
  `/usr/share/ca-certificates/.../*.crt` system certificate). The role's files
  and leaf source point to the existing physical ingress config with source
  field `/PublicCertificate`; do not fabricate a service issuer field.
* Native plan, apply and dual witness paths bind the exact old release to
  the original signed review and its distinct webhook DER/endpoint evidence.
  The old fullchain is verified at the actual original observed/review times.
  The successor (or still-valid retained chain) is independently verified at
  the new time and through the exact reviewed >24h lifetime horizon. No
  expiry, key, route, root or historical signature is waived. A changed
  public leaf must have later expiry, non-regressing issuance time, identical
  leaf SPKI and exact SAN extension; newly issued intermediate certificates
  must form the complete ordered chain to the exact already-approved root.
  All private roles and stock trust pins retain their original checks.
* For a changed chain, build the unsigned public-only stage packet from the
  actual renewal config with the new installed certificate and intended
  horizon (keep the actual private copies on their owner-controlled host):

  ```sh
  umask 077
  capacity-ledger inspect-post-terminal-public-webhook --config PRIVATE_RENEWAL_JSON > held-gateway-public-webhook-successor.json
  sha256sum held-gateway-public-webhook-successor.json
  ```

  The command opens no database, does not contact a server, sign, install or
  start any service. It emits canonical JSON without a newline, and prints
  `public_webhook_successor_sha256` to stderr. Have the original independent
  reviewer inspect exact historical/actual staged material, endpoint, root,
  physical configured paths and both config snapshots. Add this digest to
  the unsigned held-gateway review's `public_webhook_successor_sha256` field,
  and transfer the packet as `held-gateway-public-webhook-successor.json`
  to the original offline reviewer alongside the existing held-review inputs.
  The existing `signroutes post-terminal-held-gateway-review ...` command
  now verifies that packet and cryptographic chain/horizon before signing.
  The signature must correspond to these exact bytes; changing either
  configuration, any certificate byte, or the horizon requires new review
  and a new exact owner plan before a floor exists. Never rewrite an existing
  floor to extend a certificate lifetime. An interrupted continuation can
  refresh only the approved observation fields of the same immutable plan,
  not either successor chain or its reviewed digest.
* At the subsequent separately authorized physical listener observation,
  the attestor checks the actual reviewed retained/successor bundle, measured
  system root and membership in the installed CA bundle, then performs a
  normal TLS-only handshake with exact peer DER order and verified historical
  hostname. For a renewed private metadata/callback certificate, the exact
  configured private leaf, pinned CA and their SPKIs must also match the native
  plan and the actual private listener TLS-only handshake. These readbacks
  are signed by the original independent reviewer before enrolled activation.
  The prior offline native transaction stays grant-paused; the distinct
  physical proof is still required before authorizing an actual live gateway.
  This does not send a webhook, enable a pool, or authorize starting a
  stopped listener. The native stage cannot claim fresh physical endpoint
  evidence before that separately held observation passes.

### Colocated dormant-stock inventory recovery (#1288)

A recovery graph is **not** an added system-service allowlist or amended
installation. If the irreversible original central floor and both exact host
floors/successor journals already exist, but the original reviewed B inventory
roster excludes the actual native colocated applier/reader, keep every original
floor, role file, config digest, original plan, lineage and certificate
unchanged. Do not resume the writer, enable pools, hide the reader, start the
ordinary gateway or replace the original plan.

Use only the original independent reviewer plus the separate enrolled owner.
After the original permit has actually expired, stage fresh signed v2 held
evidence and the following bounded v3 continuation (not a new initial
approval):

1. Verify exact original retained ledger/identity, paused generation 1, absent
   central committed renewal/seal, installed original paired host floors and
   successor journals, unchanged installed role snapshots. Independently
   inspect every process tuple and exact executable/cgroup/UID/argv; measure
   the original stock namespace and loaded generation via the dedicated
   dormant reader's read-only inspection. Review the exact config/recipe
   hashes and ledger/identity backing object identities. Use a separate
   `post-terminal-roster-evidence.json` containing actual evidence, not a
   fabricated roster. The `post-terminal-roster-supplement/v1` graph binds
   these facts to the immutable plan. Only the fixed B recovery collector,
   one native applier, one dedicated reader and the reader's direct
   read-only nsenter/IP/nft helpers are authorized; no shell or diagnostic
   requester is included. Original A collector and both original
   commissioners remain unchanged. A helper may exec in-place only to its
   exact read-only IP/nft phase in the reviewed stock network namespace.
2. The original reviewer signs `post-terminal-continuation-review/v3` with
   the typed `recovery_roster` graph, fresh held evidence and both installed
   classifications, independent site and graph evidence files. The owner
   signs a separate v3 continuation permit over that exact review, full
   30 minutes or refusal. Package exact original `plan`, `review`, and
   `permit` in a private root-owned authorization file. The collector and
   applier must see identical authorization bytes. Never store keys there.
3. Start the reviewed B collector with `capacity-dir-lane-birth inventory-recovery
   <original-inventory-config> <authorization>`, under its exact signed
   original service cgroup with its reviewed new binary. It verifies the
   original local permanent host floor and successor before/after every
   full physical inventory, checks the original config bytes and exact
   graph. No ordinary/legacy request is accepted by this mode.
4. Directly execute the separately reviewed native applier under its exact
   service cgroup with mapped original ledger and identity:
   `capacity-ledger dir-renewal --mode post-terminal-continuation-apply
   --source <ledger> --identity-file <identity> --config <reviewed-config>
   --original-plan <original-plan> --witness <new-absent-witness-path>
   --recovery-authorization <authorization>`. Use exactly the reviewed
   argument ordering. The native process first verifies the existing
   original floor and authorization, then runs **all five** pinned
   read-only probes (two commissioners, two physical inventories and the
   dedicated stock read), with a maximum 30-second preflight. B requires
   the explicit roster challenge and real exact process graph; stock must
   echo a fresh challenge and exact measured reader generation. The
   applier emits a typed native preflight receipt containing exact paired
   challenge evidence digests, nonce, roster and process proof, source
   generation and UTC timing. It creates no record or floor.
5. The original reviewer independently inspects the actual receipt and
   original evidence/custody, retains it as
   `post-terminal-continuation-native-preflight.json`, and binds the exact
   receipt in the final signed witness's `recovery_preflight`. The native
   applier waits at most 30 seconds from receipt completion, and stops if
   authority expires; publish the newly signed witness atomically to the
   previously absent exact reviewed path while the applier is still
   waiting. A missing, stale, conflicting or replayed witness stops the
   attempt. The application repeats all five actual native probes after
   the independent final witness; the live witness remains 30 seconds,
   not 30 minutes. New B and A challenge proofs and stock nonce must
   differ from preflight; native commit/readback retains exact preflight
   and new live proof digests in the original immutable renewal receipt.
   Do not repeat a mutation on uncertain outcome; inspect original
   readback, and when held use a newly measured v3 continuation under
   proper authority.

For a future **unfloored** candidate, before exchanging the initial owner
approval, run the read-only
`capacity-ledger dir-renewal --mode post-terminal-roster-preflight --source
<ledger> --identity-file <identity> --config <candidate-config>
--proposed-roster <proposed-graph>`. This checks exact original ledger,
candidate plan, absent central floor, and static inclusion of the exact
proposed collector/reader/applier/qualified helper executable+cgroup+hash
tuples in the original reviewed role snapshot, with the successor snapshot
hash unchanged. A mismatch holds the candidate, before irreversible floors.
Where the retained **original** role TLS and commissioning are still valid,
add `--rehearsal-recipe <approved-original-role-recipe>` for a bounded
30-second actual five-route timing rehearsal on the original roles.
An omitted rehearsal reports explicitly unobserved; if expired or
unreachable, hold or separately document the limitation. Do not assert or
fabricate a successor handshake before its actual host installation, and
do not silently bypass or broaden a roster to rescue an initial plan.
