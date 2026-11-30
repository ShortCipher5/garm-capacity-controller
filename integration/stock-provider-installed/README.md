# Stock GARM → candidate provider → gateway: two repository pools, one slot

Run `integration/stock-provider-installed/run.sh` on Linux/amd64 with the
repository Go toolchain and CGO. The script downloads the official v0.2.2
release and verifies both archive and binary SHA-256. To reuse an existing
download, pass the binary path as the only argument. The test builds
`cmd/capacity-provider` from **this checkout**. No administrator account,
GitHub secret, Docker, system Incus, real repository, or deployment URL is
required. A missing binary in an ordinary `go test ./...` is a skip, not
a qualification pass.

## What runs

1. A real, unmodified stock GARM process initializes private SQLite state and
   two distinct synthetic repositories. Each repository owns a stock pool
   with its own provider configuration. Both start disabled, with no idle
   runner or prior state.
2. The test reconciles the empty offline ledger, gives only the first pool a
   single exact grant, and sets the shared host/global runner ceiling to one.
   Then stock enables both pools and requests one idle runner in each.
3. Stock runs the compiled plugin as child processes. Its own generated
   controller ID, pool UUIDs, runner names and default Linux bootstrap payload
   pass over the real v0.1.1 ABI. Pool-specific stock-create leaves and
   separate lifecycle leaves reach real gateway handlers over verified mTLS.
4. The first stock pool reaches `running`; the second reaches `error` after
   its create has actually entered the gateway. The production admission code
   records one winning reservation in an **offline** SQLite ledger. The test
   requires exactly one mTLS POST at the simulated Incus backend, no DELETE,
   and an explicit capacity denial when a grant is attempted for the
   second pool. A policy/configuration/sequence error is **not** a pass.

This does **not** run a native owner, boot a guest, register a GitHub runner,
make GitHub send a job, use the named Incus 7 project limit, enable
production writes, or establish replay/retirement/slot reuse. The forge and
Incus server are loopback test doubles. Stock's `running` here is its
provider lifecycle state, not a successful workflow. The grant in this test
is issued by the fixture rather than a demand collector; the cap is a
shared host/global limit, not an independently exercised server-group
configuration. No gateway guard is disabled.

The second scenario drops the HTTP response **after** the real gateway
handler accepts the winning CREATE, without changing the request or issuing a
second physical CREATE. Stock sees an error, not a success. It is then
killed and restarted with its original SQLite file. The fixture requires both
same stock row identities to survive and to retry cleanup, the winning charge
to remain intact, and no extra simulated Incus create/delete. In both
scenarios a separate SQLite handle verifies that the original CREATE
observation still matches the stock runner name, controller, pool, and
simulated UUID/generation. This is a stock-process restart; it is not a
native-owner failover or proof of physical slot turnover.

## Completing the installed proof

Use the [two-repository witness](../../deploy/runtime/trusted-job-recovery/stock-pair.md)
with the authorized disposable stack. Keep the real Incus 7 named project
hard-limited to one instance (or one container and zero VMs), rather than
relying only on stock pool settings. Capture the exact build and verified
provider origin, two distinct eligible repositories/jobs/pools, A's guest
UUID/generation and runner registration, and B waiting while A's full charge
is retained. Proceed to A's authoritative retirement/absence and B's new
incarnation only when the supported owner/release path is available; do not
synthesize its receipt or release headroom manually. Repeat for lost ACK,
restart and turnover, and collect real utilization for the same job/guest
identities before calling the installed deployment qualified.
