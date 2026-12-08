# Independently retained managed-writer checkpoint

This optional custodian is an independent high-water source for the
read-only managed writer. It does not install a write adapter, settle an
interrupted GARM request, issue a continuous writer lease, or touch stock GARM. It is
off when not explicitly configured. Numbered epochs belong only to this
checkpoint authority, not to GARM or an admission generation.

## Trust and installation

Build the two binaries from the same reviewed revision:

    go build -o capacity-writer-custodian ./cmd/capacity-writer-custodian
    go build -o capacity-managed-writer ./cmd/capacity-managed-writer

Before installing, approve exactly one independently administered custodian.
Its state, recovery administrators, TLS server key and backups must be
outside the controller's restore and credential domain. Pin its literal
private HTTPS endpoint (RFC 1918, IPv6 ULA, loopback, or a reviewed CGNAT
overlay), exact server SPKI, immutable authority ID, controller
scope, original journal lineage and reviewed epoch. Separately enroll the
dedicated client SPKI on the custodian. The client and server keys cannot be
the same as the managed-settings proxy, GARM, controller or inspection keys.
Never fall back to an unpinned endpoint, an old epoch, matching stock
settings, a local copy of the independent state, or the same administrative
restore domain.

The custodian's root-private JSON config has:

- `store`: an absolute path in a custodian-owned mode-0700 local directory.
- `binding`: fixed `authority`, `scope` and `lineage` lowercase SHA-256
  identities (64 hex characters, nonzero and distinct).
- `reader`: optional for local commands, required for `serve`; has explicit
  literal `listen` address and port, `client_spki_sha256` exact reader key,
  and private `tls` files (`ca`, `certificate`, `key`).

The managed writer`s private config still requires `read_only: true`
and its existing `local_custody`. It can optionally add `writer_anchor`:
`endpoint`, the identical fixed `binding`, `custodian_spki_sha256`,
independently reviewed `expected_epoch`,
and separate `tls` files for the dedicated controller-side reader.
Keep the settings journal and the local owner lock/checkpoint unchanged by
refusals; the new remote check is an additional veto, not a replacement.

## Operator flow

Run these **on the separately approved custodian**, not the controller.
Use root-private canonical absolute config/input paths and coordinate
offline with all writer sources fenced. Nothing here instructs a stock write.

    capacity-writer-custodian initialize "$custodian_config" "$genesis_input"
    capacity-writer-custodian serve "$custodian_config"
    capacity-writer-custodian inspect "$custodian_config"
    capacity-writer-custodian prepare "$custodian_config" "$advance_input"
    capacity-writer-custodian inspect "$custodian_config" "$original_request_input"
    capacity-writer-custodian commit "$custodian_config" "$advance_input"

First use only: the genesis JSON contains `epoch`: 1 and the exact reviewed
`checkpoint_sha256` from the local custody command. Initializing cannot
adopt existing state or repair a missing store. Do not initialize during
recovery. `serve` exposes only one fixed TLS 1.3 mTLS GET; the query-only
database handle has no remote prepare, commit, recovery, or arbitrary
request endpoint.

The advance input has a new independent 64-character hex `request_id`,
plus `previous` and `next` exact epoch/checkpoint objects. Only previous
epoch plus one with a different checkpoint is valid. After reviewing the
offline snapshot and independently confirming the predecessor, `prepare`
durably records that exact original and holds witness reads. `commit`
must use the same reviewed input. It atomically compares the predecessor
and publishes its one successor together with the original receipt.
A failed/interrupted completion either retains the original hold or has
its exact committed custodian receipt. No second operation may clear it. The custodian checks its exact v1 SQL
schema and the retained predecessor chain before accepting or reporting
these records. This validates supported installed history, not resistance
to an administrator controlling that custodian.\nDo not retry blindly after output loss; the inspect input is only the
original `request_id`. A receipt belongs to **this custodian transition**,
never to a stock request. A failed prepare cannot make a successor eligible:
the successor cannot be committed until the exact hold exists. There is
no automatic advance, rollback, abort or force-clear.

During managed Startup/Resume the controller checks the actual local
query-only journal, issues a fresh random challenge to the pinned server
and checks the exact independent epoch, scope and digest. It checks local
state again, and repeats the bracket before exposing the protected
read-only handler. A held, wrong, older/newer, replaced or unavailable
source is refusal, not a fallback. It does not continuously hold the
external custodian lock once the startup observation completes. A forced
local shutdown and a network response do not prove stopped handlers or
a stock operation outcome.

## Qualification still required

Before relying on this in a chosen topology, independently demonstrate the
separate administrative/credential and restore domains, durable local
filesystem and no alternate custodian writer; rehearse only in an approved
disposable environment. Verify the fixed authenticated route, deny old
controller snapshots and held advances, recover the custodian's exact
receipt after interruption, and ensure a controller backup cannot restore
the custodian credentials or storage. Preserve state on mismatch. A joint
rollback of both trusted domains, or control of both administrative roles,
is outside what this process can establish. Stock settings must still be
observe-only until a separate installed contract proves exclusive all-writer
ownership, no late accepted writes and the outcome of each exact request.
