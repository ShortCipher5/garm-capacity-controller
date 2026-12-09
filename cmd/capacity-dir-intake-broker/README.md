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
2. **Serialized intake gate (`OPEN -> SEALING -> SEALED -> SETTLED`)**:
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
     release + archive SHA-256) and runtime eligibility
     (`GET /actions/workflows/{id}` active + `GET /actions/runners` conflict check).
   - Persists `in_flight` BEFORE forwarding and persists `accepted` BEFORE
     delivering the HTTP response to `Runner.Listener`.
   - When `CloseAndSettle` runs, durably seals first (`sealing`), rejects new
     intake locally with `403`, and waits for at most one in-flight call so any
     racing assignment is durably accounted for and must settle before certification.
   - Lost upstream replies, unknown non-empty payloads, or crashes with
     `in_flight != nil` lock permanently to `ambiguous_held`.
3. **Strict completion identity & durable settlement**:
   - **No single-assignment fallback**: `completejob` / V1 jobrequest completion
     must carry an explicit matching correlation key (`planId`, `jobId`, or
     `runner_request_id`) and zero conflicting runner/job coordinates.
   - Uses copy-then-persist-then-swap on every state write: a persistence error
     never mutates in-memory committed state and never issues a receipt.
   - Requires exact non-zero `(RepositoryID, RunID, RunAttempt, JobID)` match,
     pinned `WorkflowID` in `allowed_workflow_ids`, independent authenticated
     GitHub completion (`CIHealthSource.VerifyExactGuardedDirCompletion`), and
     protected guest terminal corroboration (`protectedinit` `state.json` with
     `GuestNetworkClosed == true`), then advances its independent `writeranchor.Store`
     before signing `DirIntakeFenceEnvelope`. Lost ACKs recover by exact readback.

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
