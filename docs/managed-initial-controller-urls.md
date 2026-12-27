# Fresh stock controller URL commissioning (disposable protected lane)

The exact stock v0.2.2 URL gate requires nonempty metadata, callback and agent
URLs before its authenticated resource collections become available. The native
controller read/update endpoint is exempt. The guarded DIR protected runner
launches pinned GitHub `Runner.Listener` with mediated egress and receives JIT
configuration; it does not launch upstream GARM agent. Keep the actual stock
agent endpoint **local** rather than exposing a speculative websocket edge.
The approved value is `https://127.0.0.1:9998` (stock agent base URL); the code
probes the actual `/agent` path under pinned stock TLS without credentials and
requires 401/403, not a nonexistent route. No guest agent connectivity is claimed.

Before configuring the other three URLs, independently commission and review
real HTTPS endpoints and their certificate chains, keeping metadata/callbacks
private and the signed webhook route narrowly scoped. No public raw stock admin
endpoint, dummy URL, direct guest Internet route, or unapproved network mutation
is permitted. The three exact native base paths are `/api/v1/metadata`,
`/api/v1/callbacks`, and `/webhooks` (stock appends the controller UUID).

1. On the exact fresh, protected, unpublished managed deployment, pass the
   root-only `inspect-initial-controller-url-generation` with JSON `Boundary`
   (private existing specification) and `network_id` (reviewed dedicated labeled
   internal Docker bridge ID). It produces exact stock/controller and all three process generation pins
   (including host boot ID/kernel namespace identity), a canonical
   `fresh_stock_proof` and `fresh_empty_stock_evidence_sha256`. Before URLs
   unlock collection GETs, the proof uses one bounded read-only SQLite
   transaction on the actual open/mounted stock DB inode, exact controller UUID
   and eleven zero table counts, plus the actual blank native URL/CA state and
   exact mounted provider-empty base files.
   There is no database write; no immutable-WAL shortcut or API substitution.
   The actual authenticated stock provider list is checked after URL setup.
2. An independently authorized reviewer prepares the exact signed review JSON
   with `version: managed-stock-controller-urls-review/v1`, `generation` (the inspector output’s `generation` object), `metadata_url`, `callback_url`, `webhook_url`, `agent_url`
   (the fixed local stock base), `protected_runner_agent_unused: true`,
   `ca_bundle_sha256` (canonical public PEM root bundle), `route_leaf_sha256`
   (map `metadata`, `callback`, `webhook` to SHA-256 DER leaf pins),
   `reachability_evidence_sha256` (same roles to actual independently observed
   route/TLS evidence hashes), `fresh_empty_stock_evidence_sha256` (the actual canonical digest from the
   inspector; not an arbitrary witness hash), and `IssuedAt`, `ExpiresAt` UTC RFC3339 time values with validity at most
   24h. The reviewer signs the exact JSON bytes with its independently pinned
   Ed25519 signing key; no signing private key is placed on stock.
3. Stage these root-owned mode0600 files in the protected supervisor-admin
   directory: `controller-url-review.json`, `controller-url-review.sig` (raw
   64-byte Ed25519 signature), `controller-url-review-public.pem` (PKIX Ed25519
   public SPKI PEM), `controller-url-ca.pem` (canonical public root CA bundle),
   and `controller-url-{metadata,callback,webhook}-cert.pem` (public leaf first,
   optional intermediates). Also stage `controller-url-{metadata,callback,webhook}-evidence.json` files, each signed indirectly by the exact hash in the reviewed manifest. Each has version `managed-stock-route-evidence/v1`, role, exact generation, URL, observed leaf DER SHA256, `endpoint_reached=true`, `admin_surface_excluded=true`, `private_only=true` for metadata/callback, `hmac_only=true` for webhook (other roles false), and observed_at UTC. The evidence must reflect an actual independent observation, not fabricated flags. The CLI validates the reviewed leaf pin, actual
   certificate chain and server hostnames offline. It cannot demonstrate route
   reachability itself; the signed independent evidence does not replace later
   installed route and egress verification.
4. `capacity-managed-garm commission-initial-controller-urls <recipe.json>` recipe
   has `Boundary`, `review_sha256` (exact signed JSON SHA-256),
   `reviewer_spki_sha256` (independently approved public DER SPKI SHA-256).
   It refuses any preexisting URLs/CA or prior attempt, and writes a durable
   exclusive intent before the fixed namespace-local typed stock controller PUT. The exact signed
   canonical SQLite/mounted-file proof digest is re-observed before intent and
   immediately before PUT; approval validity is checked again at dispatch with
   a deadline bounded by signed expiry. After the intended update, the native
   read-only snapshot must contain precisely the new reviewed URLs and CA byte digest;
   only that intentional URL/CA state is excluded from the invariant comparison. The original controller row identity, creation/deletion state, stock default release URL, empty agent version/cache, minimum job age backoff 30 and disabled tool sync/insecure-agent flags remain bound; the native update timestamp may change.
   The authenticated API also independently verifies the full new URL/CA
   values and all eleven zero resource/history collections.
   It requires exact authenticated readback and all eleven empty resource/history
   observations, no providers, unchanged real process generation, and records the
   completion. It creates no credentials, pools, endpoints, reservations or jobs.
   A lost/partial result is held; never replay the write or reset the journal.
5. The initial provider stage/install and first credential creation require the
   protected commissioning receipt and re-read the exact stock URL settings,
   signer and certificate evidence. A reviewed configuration completion is not
   a live network qualification. Certificate/route drift, unqualified external
   access or any missing independent current site evidence holds the pilot.

6. Before external credential creation on the successor generation, the same
   independently pinned reviewer must re-observe the actual route/TLS leaf and
   narrowed scope for the new generation, then stage `controller-url-current-review.json`
   (version `managed-stock-current-route-review/v1`, current generation,
   `initial_review_sha256`, `route_evidence_sha256` by role, `IssuedAt`/`ExpiresAt`
   UTC with validity <=15 minutes), raw detached `controller-url-current-review.sig`,
   and matching `controller-url-current-{metadata,callback,webhook}-evidence.json`
   (fresh observations using the same fixed path and original leaf pins). This
   is independent route evidence, not a direct external network operation by the
   supervisor. Credential enrollment is deadline-bound by this witness and revalidates it immediately before the one-shot POST; a refreshed witness cannot extend a started operation. Re-observe again before later provider/job commissioning as needed.
