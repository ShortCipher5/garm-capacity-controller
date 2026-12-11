# Guided enrollment for a prepared stock GARM site

This is an opt-in administrative workflow. It never enables a runner pool,
creates placement capacity, or changes the live broker policy. It is not
permission to run the workflow on an enrolled server.

Register in native GARM with the approved GitHub App credential. Commission
the exact registration returned by native administration alongside the
independently pinned GitHub repository and owner identities. In Add Server,
review the authenticated readback and explicitly link or refresh it. An
ambiguous native result requires resolution in native GARM before commissioning.
The retained link is a record of a verified manual association. Compatible
automatic registration uses its own original request acknowledgment.

1. **Inspect and enroll.** Use the exact authorized setup target and its
   independently approved Incus connection. The latest review must agree with
   endpoint, project, daemon key, storage pool and available resources. Initial
   enrollment is disabled. Stock may use `dir`; this is not guarded ZFS
   qualification. In the absence of the separately qualified native package
   worker, prepare Debian prerequisites manually and inspect again. If prepared
   setup was interrupted, use **Verify original completed setup receipt** to
   read the exact durable host receipt and recheck the restricted connector.
   An incomplete, expired or mismatched receipt leaves setup held.
2. **Review and stage the stock pool.** Configure `guided_stock_pool_stage`
   for one preapproved repository, provider, and canonical stock template
   specification. For a stock manual handoff set `manual_repository_handoff`
   with `controller`, `github_source`, `github_owner_id`, `credential_name`,
   `credential_id`, and the native credential's exact `credential_updated_at`.
   Use the same repository UUID as `github_repository_review` and the GARM
   read allowlist. Omit `origin_request_id` for this mode. Supply separate protected
   read and stage credentials and leaf pin for the same stock control endpoint.
   The stage capability can submit exactly one reviewed disabled-pool action
   in the retained journal. It cannot write any other settings, create a
   repository/provider, or start a runner. The management UI requires a fresh
   exact review and explicit confirm.
   To manage several native registrations on the same gateway, configure
   `admin.native_repository_scopes` as an array of up to 32 entries. Each
   entry contains its own `github_repository_review` and
   `guided_stock_pool_stage` objects with the pins described above. Leave
   the top-level `guided_stock_pool_stage` unset. Each GitHub numeric ID,
   slug and GARM repository UUID must be unique. Include each repository
   and provider in the existing authenticated reader allowlists. In Add
   Server, select the commissioned repository before reviewing its handoff
   or disabled pool. After a lost response select the same repository to
   recover its original receipt. The collection uses the per-repository
   lifecycle controls for inactive links and supports the dedicated disabled
   pool writer. The legacy single-scope settings writer and dormant group
   intent remain available through the top-level configuration.
3. **Link only the returned original scope.** For a configured dormant group,
   use the original pool UUID retained by the stage journal, then get fresh
   verified repository and pool evidence. An administrator must separately
   confirm the exact endpoint, enrolled host, group and pool. Historical stage
   output alone cannot prove the pool is still disabled or permit linking.
4. **Record inactive group intent.** Review the named group's current policy
   revision and exact original linked pool. Confirmation records only inactive
   membership intent. Live `broker_policy` is not edited: even a nominally
   zero-capacity pool can affect policy evaluation if it lacks a qualified
   runtime profile. Policy publication and placement require a separate
   qualified and authorized change.

5. **Publish and manage the verified policy link.** In **GARM settings → Repository
   lifecycle**, inspect the commissioned repository. **Record inactive pool
   link** saves the exact disabled pool and enrolled host before the runtime
   mapping is commissioned. It leaves admission topology and policy untouched.
   **Link verified pool to capacity policy** rechecks native disabled readback,
   enrollment and the matching ledger pool profile, then publishes zero caps.
   Use the existing **Repository capacity policy** screen for
   weights, caps, warm idle and server group assignment. An optional
   `guided_stock_pool_stage.settings_writer` with its own `token_file` and
   `tls` credentials lets the existing reviewed settings form edit the exact
   linked scope. Its separate GARM settings opt-in, qualified admission
   routing and exclusive writer commissioning are required.
6. **Drain, unlink and verify native removal.** Pause new controller claims
   and drain existing runners using the authorized native GARM workflow.
   Outstanding and unused-grant charges block controller unlink. Withdraw an
   unpublished inactive link in Repository lifecycle before native removal. Remove
   pools/scalesets and unregister in native GARM. Select the commissioned
   repository again and use **Verify native GARM removal** for authenticated
   exact readback. The journal retains the verification timestamp.

Keep the stock journal on the original retained volume; an earlier restored
copy cannot prove a remote request did not commit. A lost or uncertain response
requires checking the original receipt, never sending a second create.
Unavailable receipts stay held. See [stock repository origination](tier2-repository-origination.md).

## Existing and partially configured host monitor adoption

For an existing or partially configured host without a prepared-image receipt,
set `incus_setup.targets.<id>.monitor_commissioning.allow_existing_host: true`
(default `false`). This selects the separate
`garm-tier2-existing-host-monitor-commissioning/v1` signed receipt domain; a
prepared-image receipt cannot be replayed as an existing-host contract, nor
vice versa.

Before recording an adoption, the gateway independently verifies:
- the canonical Ed25519 receipt pinned by `receipt_sha256`, `publisher_file`,
  `pressure_envelope_sha256`, `roster_sha256`, `observer_config_sha256`, and
  `site_epoch`, within its bounded validity window (at most 24 hours);
- the exact Add Server target ID, target scope digest, SSH host SPKI digest,
  current `machine_id_sha256`, and current kernel `boot_id`;
- the active `disabled` connected enrollment and approved connection revision
  in the ledger (origin, scope, project, endpoint, storage pool, and daemon
  SPKI), with no setup-anchor or host-provision receipt required;
- a fresh mTLS `/1.0` read in which the configured Incus client certificate is
  actually selected and the verified daemon leaf, server SPKI, origin, and
  project scope match the signed contract;
- the restricted zero-argument SSH monitor inventory and a fresh held
  timestamp read on the existing observer TLS listener using the dedicated
  timestamp client role.

Adoption never starts, stops, replaces, or reconfigures the host's monitor or
Incus services and never enables placement. Host revocation or re-enrollment
revokes the adoption atomically in SQLite. When live enrollment or observer
checks are unavailable, restricted inventory remains diagnostic-only
(`absent`, `installed_inactive`, `installed_not_enrolled`,
`installed_health_unknown`, `stale`, `ownership_mismatch`) and adoption is
withheld. The Add Server preflight reports `lineage: "existing_host"` and
whether adoption was recorded or withheld.

Exact external inputs still required from the site trust owner (never
fabricated by the controller):
1. The signed existing-host commissioning receipt (issued offline with the
   independently held publisher key) binding the exact machine, boot, Incus
   daemon/client SPKIs, active disabled enrollment ID, observer SPKIs, and
   dedicated timestamp TLS role.
2. Protected root-owned (`0444`) receipt and publisher files, the dedicated
   timestamp client key/certificate and CA, and the restricted SSH probe key
   and unexpired `garm-tier2-monitor-inspect/v1` probe receipt on the target.
3. For prerequisite package changes on existing/partial Debian 13 hosts, the
   reviewed `dnsmasq-base` archive closure, pinned `man-db` trigger/confined
   effect manifest, static worker/witness artifacts, and approval/witness keys.
   Retained `config-files` package state, systemd/init service mutations, and
   unpinned maintainer scripts or triggers remain outside the bounded worker
   and require native host administration followed by re-inspection.

No live action was used to validate source fixtures. Independently commission
keys, scope, controller identity, backups and isolated acceptance before any
deployment. Omit this optional configuration to use existing administration.
