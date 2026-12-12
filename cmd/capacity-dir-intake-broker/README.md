# Mediating Runner Intake Broker (`capacity-dir-intake-broker`)

Default-off host-side runner intake-closure authority implementing
`internal/dirintake.AuthorityBackend` for guarded Incus `dir` scaling (#907).

```sh
capacity-dir-intake-broker provision-ca PRIVATE_CONFIG
capacity-dir-intake-broker provision PRIVATE_CONFIG
capacity-dir-intake-broker preflight PRIVATE_CONFIG
capacity-dir-intake-broker serve --allow-experimental-dir-intake-broker PRIVATE_CONFIG
```

## How It Enforces Protected Runner Transport, Intake Closure & Settlement

1. **Narrowly scoped runner control-plane TLS CONNECT mediation**:
   - Handles stock `.NET Runner.Listener` `HTTPS_PROXY` (`HTTP CONNECT <host>:443`)
     using a per-runner **Name-Constrained** CA (`PermittedDNSDomainsCritical: true`,
     `PermittedDNSDomains: ["actions.githubusercontent.com"]`, `MaxPathLenZero: true`)
     loaded into the guest via `protectedboot.ControlPlaneMediation` (`SSL_CERT_FILE`
     + `SSL_CERT_DIR=/nonexistent`). System `/etc/ssl/certs` is never modified.
   - Refuses non-control-plane hosts (`github.com`, general internet, IP literals),
     non-443 `CONNECT` ports, SNI mismatches, and unrecognized control-plane
     paths/methods by default (`403 Forbidden`) without contacting upstream.
   - Never logs bearer tokens, JWTs, `.credentials`, or raw payloads.
   - `preflight` and `serve` verify read-only via `nft -j list table inet <table>`
     (`VerifyNoDirectPathNFTables`) that the host enforces the exact no-direct-path
     policy (`deploy/guarded-dir/nftables/garm-dir-mediated-egress.nft.template`)
     blocking all forwarded guest egress and allowing only `guest_ip -> host_transit_ip:broker_port`.
2. **Automatic pre-START commissioning & continuous egress enforcement**:
   - With `allow_dynamic_commission: true`, the broker provisions in `uncommissioned`
     state (blocking all proxy traffic with `403`) until normal stock `CREATE`
     calls `POST /v1/intake/commission` (pinned `commissioner_spki_sha256` mTLS
     role) with exact `(Allocation, RunnerID, RunnerName, OwnerIncarnation,
     OwnerScopeSHA256, WriterGeneration, AllowedWorkflowIDs)`.
   - The broker returns an Ed25519-signed `CommissionReceipt` carrying the bound
     `ControlPlaneMediation` and public Name-Constrained CA PEM; the writer
     persists the handoff in SQLite (`guarded_dir_broker_commissions`) and
     delivers `/etc/garm-capacity/broker-control-plane-ca.pem` (`0444`) +
     `launch.json` via `nativeapi.DeliverBootstrap` BEFORE `START`. Replaying the
     exact request recovers lost commissioning ACKs idempotently without
     reprovisioning; conflicting runners fail with `ErrIntakeConflict`.
   - The installed broker requires independent continuity evidence. It uses a
     pinned TLS 1.3 mTLS read-only client and has no egress signing key. The
     nftables snapshot is diagnostic. The independently commissioned authority
     must prove the exact allocation's enforced lifetime through intake
     closure. Incomplete coverage or an active broker restart holds settlement.
     [Installed continuity gate](../../deploy/guarded-dir/INSTALL_HANDOFF.md#independent-egress-continuity-gate)
3. **Serialized intake gate (`UNCOMMISSIONED -> OPEN -> SEALING -> SEALED -> SETTLING -> SETTLED`)**:
   - Mediates stock `actions/runner` `2.338.2` intake calls (`POST /session`,
     `GET /message`, `POST /acknowledge`, `POST /acquirejob`, plus V1
     `/messages` / `/sessions` fallback) for ONE original
     `(Allocation, RunnerID, RunnerName)` under pinned protocol profile
     `github-actions-jit-v2-v1/2.338.2` (official `linux-x64` archive SHA-256
     `baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40`, `arm64`
     `670adb2f268fe21dcbb58b3db0e0aa9d5b3bddfe2c651481336e561ff86de945`). Enforces
     pinned `2.338.2` on `POST /session`, `GET /message`, and `POST /acknowledge`;
     unknown or older versions remain held (`unapproved_runner_release`).
   - `preflight` performs read-only GitHub registration eligibility
     (`GET /repos/{owner}/{repo}/actions/runners/downloads` matching exact
     release + archive SHA-256 + deprecation cutoff dates) and runtime eligibility
     (`GET /actions/workflows/{id}` active + full paginated `GET /actions/runners`
     checking exact numeric ID and pre-assignment same-name conflicts, holding on
     incomplete inventory). Preflight always reports `live_assignment_certified: false`.
   - Persists `in_flight` BEFORE forwarding and persists `accepted` BEFORE
     delivering the HTTP response to `Runner.Listener`.
   - When `CloseAndSettle` runs, durably seals first (`sealing`), rejects new
     intake locally with `403`, and waits for at most one in-flight call so any
     racing assignment is durably accounted for and must settle before certification.
   - Lost upstream replies, unknown non-empty payloads, or crashes with
     `in_flight != nil` lock permanently to `ambiguous_held`.
4. **Strict completion identity & crash-recoverable two-phase settlement**:
   - **No single-assignment fallback**: `completejob` / V1 jobrequest completion
     must carry an explicit matching correlation key (`planId`, `jobId`, or
     `runner_request_id`) and zero conflicting runner/job coordinates.
   - Uses copy-then-persist-then-swap on every state write: a persistence error
     never mutates in-memory committed state and never issues a receipt.
   - Requires exact non-zero `(RepositoryID, RunID, RunAttempt, JobID)` match,
     pinned `WorkflowID` in `allowed_workflow_ids`, independent authenticated
     GitHub completion (`CIHealthSource.VerifyExactGuardedDirCompletion`),
     protected guest terminal corroboration (`protectedinit` `state.json` with
     `GuestNetworkClosed == true`), and retained independently verified v2 opening and closing evidence.
   - **Crash-recoverable commit**: persists an Ed25519-signed `PendingSettlement`
     (`state: "settling"`) BEFORE calling `writeranchor.Prepare`+`Commit`, then
     persists `state: "settled"`. A crash between `anchor.Commit` and `SETTLED`
     is deterministically promoted to `SETTLED` on `OpenBroker` against the
     anchored head (never resetting the anchor, rejecting stale Epoch-1 rollbacks);
     a crash between `SETTLING` and `anchor.Commit` completes deterministically on
     retry. Lost ACKs recover by exact readback.

## Controlled Test Lane vs Arbitrary Shared-CI Release

- **`controlled_test_lane` (supported for disposable qualification)**: pins
  explicit numeric test `allowed_workflow_ids` (only known test workflows).
- **`shared_ci_arbitrary_workflows` (hard-held)**: explicitly refused by
  `protectedboot`, `protectedinit`, `dirintake.Broker`, and `preflight`
  (`arbitrary_workflows_require_listener_worker_credential_isolation`).
- **Why stock `actions/runner` cannot isolate arbitrary workflows**:
  `Runner.Listener`, `Runner.Worker`, and workflow steps all execute under the
  same UID (`1001`) in the same mount/PID namespace and can read
  `.credentials_rsaparams`. An egress allowlist is **not** credential isolation.
- **Smallest viable upstream/runner change**:
  1. Runner privilege separation: `Runner.Listener` under dedicated UID `1001`
     owning `.credentials`/`.credentials_rsaparams` (`0600`), spawning
     `Runner.Worker` + job steps under distinct UID `1002` with only scoped job
     IPC/token (never listener RSA credentials); and/or
  2. Atomic GitHub Actions intake-closure API returning a server-side monotonic
     fence receipt and complete dispatched/settled job list for `runner_id`.
