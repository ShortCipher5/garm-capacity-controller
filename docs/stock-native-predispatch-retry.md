# Recovering a refused stock native Create

**Supported scope:** the offline, protected native stock-provider ingress, for ordinary repository pools with a measured source and a positive JIT runner ID. This is not a production activation switch. Prepared mode, the direct-Incus compatibility facade, and active ledger lineages do not infer this capability.

## What happens when a pool has no grant?

1. Before fetching the authenticated instance and JIT metadata, the gateway snapshots the retry epoch. No slot is charged by this read. A pending receipt blocks new submissions for that name and pool.
2. Admission briefly waits for a grant. Only a known pre-allocation denial goes into the recovery flow. Under an immediate database transaction it rechecks the epoch, original scope, ledger history and absence of reservation, plan, cancellation, release, inventory collision or dispatch. It persists a fence **before** returning a random nonsecret diagnostic marker. Other placement paths cannot adopt the sealed key.
3. GARM normally invokes an immediate cleanup before it records the failure. That call cannot succeed on this receipt. If GARM v0.2.2 subsequently exposes the exact marker on the authenticated **error** row, a scheduled cleanup for that controller, provider, pool and runner may acknowledge it. The row UUID, source identity, positive GitHub runner ID and mTLS authority must all match. Neither a 404, a marker alone nor the failure of an ordinary delete authorizes a successful cleanup.
4. The acknowledgment transaction rechecks there is no submitted work and that a currently eligible grant exists for the original shape and shared limits. Otherwise the stock retry budget is not consumed by this handshake. A successful cleanup is a **no-op**, not a physical delete or accounting release. The provider returns ABI NotFound (30) only for this confirmed no-dispatch acknowledgment or the pre-existing confirmed cancellation path.
5. GARM may issue a new Create for the same runner. It must observe the fresh epoch and current source. Admission still atomically redeems one grant; acknowledgment does not reserve a grant. If a competitor wins it in the meantime, a new refusal has a different marker and generation. No old create can claim that new generation. A chargeable dispatch is never replayed merely because an acknowledgment was lost.

## Failure limits operators should know

- Each receipt is acknowledged at most once. A gateway or plugin crash after the ACK commits but before GARM consumes it can leave the GARM row stalled. Do not synthesize another NotFound, delete a ledger fence, or clear a real reservation. The stock Delete ABI has no immutable cleanup operation ID to distinguish a new invocation from a stale reply. A provider exception, killed process without a marker, missing or ambiguous error record, changed row identity, changed placement policy, or changed source also fails closed.
- A refusal is not job-completion or guest-deletion evidence. If a create ever crossed into admission/dispatch, its charge is retained and the separate verified lifecycle is required.
- The matching error text is version-sensitive. Qualify the stock executable again on upgrade. The source/gateway/owner tests use isolated TLS fixtures. The stock exec probe uses the actual v0.2.2 binary with a synthetic provider and forge. Neither substitutes for an installed two-repository workflow acceptance run.
- Schema version 33 prevents older ledger writers from adopting the new reservation semantics. Back up with the SQLite backup API before upgrading; never delete the new tables to downgrade.

## Verification

Run `go test -race ./internal/admission -run TestStockRetry`, `go test -race ./internal/gateway -run TestNativeStockBridgeUsesActualSourceAndCanonicalCoordinator/stock-retry` and `go test -race ./cmd/capacity-provider -run TestStockPluginPropagates`. The pinned [stock process probe](../integration/stock-provider-retry/README.md) separately covers stock's diagnostic transport and retry sequence.
