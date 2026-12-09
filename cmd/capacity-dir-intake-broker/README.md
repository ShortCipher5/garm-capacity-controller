# Mediating Runner Intake Broker (`capacity-dir-intake-broker`)

Default-off host-side runner intake-closure authority implementing
`internal/dirintake.AuthorityBackend` for guarded Incus `dir` scaling (#907).

```sh
capacity-dir-intake-broker provision PRIVATE_CONFIG
capacity-dir-intake-broker preflight PRIVATE_CONFIG
capacity-dir-intake-broker serve --allow-experimental-dir-intake-broker PRIVATE_CONFIG
```

## How It Enforces Intake Closure & Settlement

1. **Serialized intake gate (`OPEN -> SEALING -> SEALED -> SETTLED`)**:
   - Mediates stock `actions/runner` intake requests (`POST /sessions`,
     `GET /message`, `GET /_apis/distributedtask/pools/*/messages`,
     `POST /acquirejob`) for ONE original `(Allocation, RunnerID, RunnerName)`.
   - Persists `in_flight` BEFORE forwarding an intake call to GitHub and
     persists any returned job assignment (`accepted`) BEFORE forwarding the
     HTTP response to `Runner.Listener`.
   - When `CloseAndSettle` is invoked, durably transitions to `sealing` first,
     immediately rejecting all new intake calls locally (`403 Forbidden`)
     without touching GitHub.
   - Waits for at most one already-in-flight upstream intake call:
     - If GitHub delivers a concurrent assignment, it is durably recorded,
       allowed to acquire/complete, and `CloseAndSettle` stays `ErrIntakePending`
       until that assignment settles.
     - If the upstream call errors, times out, returns an unparseable control
       payload, or the broker crashes mid-call, the broker permanently enters
       `ambiguous_held` and blocks `STOP`/`DELETE` and release forever.
2. **Settlement certification**:
   - Requires durable `sealed` state + exact single ephemeral assignment
     completion observed on the broker + independent authenticated GitHub
     completion verification (`CIHealthSource.VerifyExactGuardedDirCompletion`)
     + protected guest terminal corroboration (`protectedinit` `state.json`
     with `GuestNetworkClosed == true`).
   - Advances its independent `writeranchor.Store` outside the writer restore
     domain and persists an immutable `settled` record before signing
     `DirIntakeFenceEnvelope`. Lost replies recover via exact readback with the
     same `FenceID` and `ClosedAt`.

## Uncontrollable Boundaries on Stock GitHub Actions & Stock GARM v0.2.2

This mediating broker enforces the boundary **only** when:
1. **Exclusive mediated egress** is commissioned on the host (`nativeegress` /
   `nftables` blocks direct guest TCP 443 to GitHub, and the controller-built
   guest image routes Actions control-plane HTTPS through `proxy_listen` using
   the broker's TLS trust boundary). Direct unmediated guest TLS to GitHub
   cannot be intercepted without a proxy/CA boundary.
2. **Strict egress allowlisting prevents credential exfiltration**: in stock
   `actions/runner`, `Runner.Worker` and workflow job steps run under the same
   unprivileged UID as `Runner.Listener` and can read `.credentials_rsaparams`.
   If untrusted jobs have unrestricted internet egress, an off-host holder of
   exfiltrated `.credentials_rsaparams` bypasses any host-local broker.
3. **Internal GitHub Actions broker protocol**: `broker.actions.githubusercontent.com`
   and `acquirejob`/`completejob` are GitHub's internal unversioned runner
   wire endpoints. Any unknown or altered payload fails closed to
   `ambiguous_held` rather than passing silently.

**Smallest supported upstream contract that eliminates TLS mediation and
off-host credential risk**: an atomic GitHub Actions API endpoint
`POST /repos/{owner}/{repo}/actions/runners/{runner_id}/close-intake` that
atomically revokes future broker dispatches server-side and returns the
complete settled/in-flight job set for `runner_id` with a monotonic fence
receipt (or UID separation inside `actions/runner` keeping `.credentials_rsaparams`
inaccessible to `Runner.Worker` paired with this host broker).
