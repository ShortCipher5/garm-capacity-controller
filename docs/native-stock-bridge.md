# Protected stock-provider bridge (dormant)

The native bridge uses the unchanged stock GARM provider protocol. It does not
invent original-preparation evidence and does not modify the prepared gateway.

## Implemented sequence

1. Match the authenticated provider leaf's exact controller/pool/provider scope
   to the saved immutable pool profile and its enrolled native domains.
2. Read the actual pending stock instance and owning pool over authenticated
   management TLS. Require exact instance UUID/name, pool, provider and agent ID;
   already-provisioned, nonpending and scale-set instances are rejected.
3. Fetch the three existing JIT credential files from the separately configured
   stock metadata origin using the supplied instance token. Preserve bytes and
   reject unsupported runner settings rather than rewriting them. Re-read runner
   settings and stock instance identity to detect changes. These reads are not a
   remote transaction or a lock.
4. Build canonical protected bootstrap JSON using only the frozen native policy's
   image descriptor. Opaque source proof retains both actual metadata registration
   and stock instance observations. Formatting is redacted and JSON serialization
   of the proof is refused; credentials are accessed explicitly in memory only.
5. Redeem an existing matching canonical broker grant. Execute through the native
   coordinator: stopped CREATE, accepted/terminal observation, quota, protected
   file delivery/readback, then START and its accepted/terminal observation.
6. Commit the confirmed original result and its opaque original handle in one
   atomic offline transaction, binding the original stock instance row and
   reservation/attempt to the immutable native incarnation and exact owning
   scope. Only then is the handle published as the provider ID.
7. Capture the root-disk generation on both sides of the held PID/cgroup
   observation during the first verified START and commit the versioned
   identity receipt — exact CREATE/START operation IDs, physical instance UUID,
   generation and dataset GUID — atomically with that handle. Authorized
   recovery returns exactly that evidence after a lost reply or restart; it is
   never rebuilt from a name, tag, listing or later lookup.

Every uncertain mutation remains charged. A repeated Create is never forwarded
again and is never answered with a live Running claim from history: stock GARM
persists the CREATE response verbatim, and current identity/liveness cannot be
authenticated on replay, so the wire path returns a safe refusal before any
source read or dispatch. The durable claim is classified first — absent,
committed, unresolved or conflicting — and only an absent claim proceeds as a
legitimate first CREATE. A missing, ambiguous or conflicting binding keeps the
charge and returns no usable handle. The exact committed handle stays
retrievable through the authorized recovery read. Identity is never
reconstructed from a runner name, labels or a current provider listing, and no
same-name replacement is substituted. Native deletion/release is not supplied
here.

## Selection and boundaries

`native_stock` is optional server configuration, keyed by pool UUID. Each entry
contains `metadata_url`, `github_url` and a `hosts` map. Host entries specify an
existing `domain_binding_sequence`, immutable protected `policy`, `owner_endpoint`,
`owner_tls` files and the enrolled `owner_client_leaf` / `owner_server_leaf`.
Management ownership reads use the configured GARM endpoint and management token,
never a bootstrap-supplied management URL or credential. Native pools must cover
all configured stock scopes; no failure falls back to the direct-Incus creator.

The startup builder and concrete facade **refuse runtime-lineage stores** and
require the explicitly prepared offline original-handle journal; no migration or
executable installs that journal implicitly. Flags,
configuration, enrollment records and passing tests cannot lift this gate. The
existing prepared gateway is unchanged. The bridge is create-only and does not
establish all-provider exclusivity, a sole management writer, protected native
startup authority, job-safe retirement, physical release, or arbitrary raw-image
rollback protection. Those boundaries must be independently implemented and
qualified before production activation.

Tests exercise actual loopback TLS, opaque source observations and canonical
SQLite admission/claims with a simulated owner. They are not live host qualification.

## Pinned stock API basis

The adapter was checked against stock GARM commit
`154638445c3949c1958b01812f69d9a1e4d82684`, not a modified controller tree:

- `apiserver/routers/routers.go:328–329` and
  `apiserver/controllers/instances.go:148–163` expose the instance **name** route.
- `runner/runner.go:925–934` requires the management credential and reads that
  instance; `database/sql/instances.go:161–167` preloads its pool, while
  `database/sql/util.go:92–97` supplies the provider and pool identity.
- `params/params.go:290–336` defines the exact JSON identity/status fields.
- `runner/pool/pool.go:973–992` saves pending state and the GitHub JIT agent ID;
  `1741–1757` sets `creating` before provisioning; `1131` invokes the provider.
- The existing stock metadata credential-file endpoints return the original
  stored JIT files. This bridge does not generate or rewrite those credentials.

Protected JIT must already specify an ephemeral runner, disabled self-updates and
`_work` as work folder. Unsupported source settings fail closed; the bridge does
not forge flags or claim an upstream atomic snapshot.

## Managed supervisor source

With `garm.managed_proxy` and the exact `proxy_server_key_pin`, native source
ownership uses authenticated supervisor provenance instead of a URL fingerprint.
No management token is configured or sent by the controller. Pool and pending
instance reads use the fixed managed projection; the latter selects exactly one
name from the bounded instance collection and rejects duplicates or source drift.

The producer sends the instance JWT only inside the fixed read-only metadata
POST body to the pinned supervisor. The supervisor authenticates the caller,
checks configured repository/provider scope and the actual stock pending
instance, then uses the JWT solely for the three fixed stock credential files.
The metadata URL in the provider command must still match configured stock
policy; it is never used as a proxy-selected destination. Original credential
bytes, runner identity and repository URL are checked before and after retrieval.
The client rejects source drift, redirects, wrong identities and oversized data;
there is no direct-source fallback or administrative-token substitution.

This closes the managed-source compatibility gap only. Production activation,
physical host qualification and safe retirement remain independently gated.
