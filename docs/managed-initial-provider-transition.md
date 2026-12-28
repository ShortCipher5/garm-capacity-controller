# Fresh managed stock initial provider installation (disposable site only)

This explicit setup lane applies to a **fresh**, exact official stock v0.2.2
managed deployment prepared with `omit_ingress_publication` and
`guarded_dir_staged_gateway`. It does not commission a writer, register any
repository, configure a GitHub credential or grant placement authority.

Stock's authenticated list APIs require controller callback, metadata and webhook
URLs first. Configure only the reviewed private/disposable site URLs using the
separately authorized native controller setup path. Do not make a public raw
admin route available, bypass stock URL validation or treat empty SQLite tables
as a substitute for the authenticated stock list observations.

1. Create a fresh ext4 verity-enabled backing filesystem on a new disposable
   file/loop mount, never enable verity on the existing live root filesystem.
   Use the `prepare` opt-in `initial_stock_network` object (`name`, `network_id`,
   `bridge_cidr`, `gateway_ipv4`, `peer_ipv4`) to emit only the stock service’s
   external precreated dedicated network, exact static IPv4 and DNS `127.0.0.1`.
   Preparation refuses a non-dedicated mount or non-ext4 parent for this option;
   it does not prove kernel verity support. Independently verify the actual
   stopped stock container/network before boot. Bootstrap the exact managed
   containers once, keeping the gateway configuration
   absent and external ingress unpublished. Verify the official `/bin/garm`
   executable and reviewed embedded `/usr/local/bin/capacity-provider` digest.
2. `capacity-managed-garm inspect-initial-stock <boundary.json>` checks actual
   stock role/resource inventories, both all-history paginated job collections,
   same three process generations and absent gateway configuration. Failures
   disclose a fixed route label only; there is no write.
3. In the root-only supervisor admin directory create a new `initial-provider-tls`
   directory, root-owned mode 0700, with exactly thirteen root-owned mode 0600
   files: the pinned public `gateway-server-cert.pem` plus for each of the two approved provider names and roles `maintenance`
   and `stock`, `provider-<name>-<role>-{ca,cert,key}.pem`. Use independently
   issued, distinct private keys, client-auth certificates and reviewed roots of
   trust. Record independent SHA-256 DER leaf pins for all four roles plus the gateway loopback server; all four CA bundles must actually verify that exact gateway certificate for `127.0.0.1` and ServerAuth; never
   copy a previous host's private admin or provider key or print the keys.
4. Supply a root-owned recipe with `Boundary` (the existing private specification),
   sorted `Providers` (exactly two names), `BridgeSHA256` (reviewed embedded
   provider binary), `internal_network_id` (the independently reviewed dedicated internal Docker bridge ID),
   `gateway_server_leaf_sha256`, `role_leaf_pins` (map keyed `<name>-maintenance` and
   `<name>-stock`), and optionally `approved_stock_proxy` (independently reviewed
   private bridge endpoint). `capacity-managed-garm prepare-initial-provider-stage
   <recipe.json>` creates a new private sibling directory, renders the provider
   config using the authenticated controller UUID, copies the same stock TLS and
   base settings, then seals each file via Linux fs-verity. Unsupported filesystem
   or partial preparation leaves a held private directory; never overwrite it.
   `capacity-managed-garm inspect-initial-provider-stage <recipe.json>` is a
   separate read-only check of the exact mounted/staged source and seal evidence
   before any transition intent is created.
5. `capacity-managed-garm install-initial-providers <recipe.json>` repeats all
   empty-stock and stage checks, persists an exclusive intent, stops ingress,
   gateway, stock, atomically exchanges the sealed stage and original stock
   config directory, then starts the same stock, gateway, ingress definitions.
   Actual Docker status, unchanged definitions and process generation are checked per transition. The pinned network must be a local internal bridge with `capacity.disposable-stock-egress=true`, a single private IPv4 subnet/gateway, only the stock namespace attached, no ingress and IPv6 disabled; this invariant is checked before/after every effect.
   The final check reauthenticates the original controller UUID, verifies the
   new generation, exact loaded stock provider names, mounted sealed config,
   and unchanged empty inventories. The retired base config remains private.
   Any ambiguous or partial effect leaves a durable pending record and blocks
   rerun. No guessed compensation or recreation is authorized.
6. If using the stock proxy, commissioning the root-only egress relay and
   independently verifying the new stock process/network generation and exact
   firewall policy is a **separate mandatory** step before any external GitHub
   access or registration. Never reuse a pre-restart namespace binding. This
   installation step does not prove direct egress exclusion, relay readiness,
   or external ingress qualification. The private gateway still remains waiting.

A successful local or installed configuration transition is not live scaling
qualification. Only separately commissioned exact native repositories/pools,
independent site/host writer roles, and the approved shared cap test can prove
turnover. No `first-run` retry, admin credential forwarding, arbitrary API proxy,
production pool change, broad network opening or activation is introduced.

## Interruption during installation (#1080)

**Preserve the reported v1 site and its journals unchanged. Use a new disposable
controller generation.** The original definition snapshots were held in memory.
A clean inspection after the ingress stop cannot recover them. Do not recreate
the intent, backfill evidence, rerun installation, start containers manually or
reuse a previous generation's reviews. Completed v1 receipts remain readable.

In an isolated VM with Docker Engine 28.5.2 and inert processes matching the
three container command, mount and network layouts, 4 of 20 gateway inspections
after the ingress stop returned the same mounts in a different order. The old
ordered comparison could fail on that difference alone. Comparing by unique
destination preserved the source and write flags and allowed all seven steps
(including a dummy directory exchange) to pass. No sleep or retry was needed.
This exercise covered Docker inspection and sequencing. It cannot identify the
historical denial or attest stock, seals, external routes or a site.

Record the fixed stderr diagnostic, for example
`initial-provider step=1 phase=precheck predicate=gateway-definition`.
Steps 0–2 stop ingress, gateway and stock, 3 exchanges directories, and 4–6
start stock, gateway and ingress. Step 7 verifies completion. A precheck denial
precedes the next pending write. On any write, dispatch or confirmation failure,
preserve all files and determine the durable prefix independently. Never infer
success or absence from an exit code, timeout, or current Docker state.

### Independently reviewed v2 continuation

1. Keep the site unpublished and quiescent. The independent URL reviewer must
   verify the original private v2 intent against retained pre-stop evidence,
   bootstrap and URL records, stock database identity and empty inventories,
   boot, process generations, container definitions, network and sealed stage.
   Verify the expected state after exactly N confirmed operations and exclude
   intervening changes. Refuse missing evidence, any pending-only action, gaps,
   extra events, a completed transition or an unproved physical state. Use a
   new disposable generation whenever the history cannot be established.
2. Off host, compute lowercase SHA-256 over the concatenation of exact file
   bytes without separators. All filenames begin with
   `initial-provider-transition-`. Start with `intent.json`, then
   `0-pending.json`, `0-confirmed.json` and each subsequent pair in numeric
   order through N−1. Include `effects-returned.json` last if present, allowed
   only at N=7. Keep the private source records protected.
3. Prepare `provider-recovery-review.json` with exactly the fields below.
   Substitute the digest, integer N (1–7) and current RFC3339 timestamps.
   Issue for at most 15 minutes. The entire continuation must fit the window.

   ```json
   {"version":"managed-provider-recovery/v1","prefix_sha256":"<digest>","confirmed":1,"IssuedAt":"<issued>","ExpiresAt":"<expires>"}
   ```

   Sign the exact review file bytes with the original independent Ed25519
   URL reviewer key off host. Place the review and raw 64-byte signature
   `provider-recovery-review.sig` in the private admin directory as root-owned
   mode 0600 files. Keep the original `controller-url-review-public.pem`.
4. Run `capacity-managed-garm resume-initial-providers <recipe.json>` with the
   original recipe. The locked coordinator derives the next step from disk,
   checks the signed prefix and revalidates the physical state. It appends
   only missing steps. At N=7 it can finish verification without dispatching
   another effect. A changed prefix requires a new independent review.
5. After completion run `inspect-current-controller-url-generation` with the
   observation recipe. Its stdout contains one JSON document. Verify the
   successor against the receipt and complete separate route review before
   enrollment. Recovery grants no permissions for enrollment or workloads.
