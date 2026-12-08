# Stock provider-origin accounting

This is a distinct admission-ledger provenance contract for stock GARM provider
`CreateInstance` calls. It does not manufacture original-preparation receipts or
activate dynamic pool routes. The original prepared runtime path still requires
its original source receipt, row observation, immutable plan and host binding.

## Trusted ingress contract

Only a credential-owning server may construct `StockProviderAuthority`, after
verifying mTLS and an exact client-leaf/controller/pool/provider allowlist. It is
not a request body or an operator assertion. The server resolves the execution
image, resource charge and permitted host set from its own configuration.

`commandDigest` identifies a canonical versioned representation of stable,
nonsecret provider command fields. Do not include bootstrap tokens, cloud-init,
instance JWTs, tools credentials or callback query strings. A renewed secret is
not a new instance identity. The transport owns normalization and rejection of
unsupported command fields.

## Atomic boundaries

`AdmitStockProviderPlacement` records the immutable stock origin, execution plan,
reservation, selected host binding and audit in the existing capacity transaction.
Stock and prepared allocations share global, host and pool budgets. There is no
parallel grant balance or native-operation journal whose charges are invisible to
ordinary admission.

`ExecuteStockProviderDispatch` verifies that exact origin, digest and plan before
checking for a previous dispatch. It uses the canonical one-shot dispatch intent,
so `CancelUndispatched` cannot release an allocation after that intent commits.
Concurrent claims across database handles allow only one callback. Legacy/prepared
reservations cannot be adopted, and stock reservations cannot use the old dispatch
entry points. Replays do not update image/profile defaults or change host.

Callback errors, cancellation, panics and invalid/uncertain outcomes retain the
original charge and prohibit resubmission. A restart does not clear an intent.
An exact confirmed response can be read; it is not authority to create again.
Certificate rotation does not silently rewrite an existing origin.

`ExecuteOfflineProtectedStockDispatch` connects that same one-shot claim and
protected callback to the atomic offline original-handle commit: the confirmed
original result, the original stock instance row and the reservation/attempt are
bound to the immutable native incarnation and exact owning scope in one
transaction, and only then is the opaque handle returned — and only that live,
just-executed CREATE may report Running.
`ClassifyOfflineProtectedStockCreate` physically reads the durable claim state
(absent, committed, unresolved or conflicting) so a repeated command after a
lost acknowledgment or restart never fetches bootstrap metadata, never
dispatches and never presents history as a live result; it receives a safe
refusal while the charge is retained. `RecoverOfflineProtectedStockCreate`
remains the authorized read that retrieves the exact committed handle from the
durable records; it never redispatches, never writes, and never reconstructs
identity from a name, labels or a current provider listing. A missing, ambiguous
or conflicting binding keeps the reservation charged and returns no usable
handle. The private
journal is prepared explicitly offline and is required before the native stock
bridge can be constructed; the runtime path stays disabled.

`RecordNativeIdentity` accepts the owner's held incarnation receipt — exact
CREATE/START claims and operation IDs, physical instance UUID, the root-disk
generation read on both sides of the held PID/cgroup observation, and the
bracketed dataset GUID — only after the matching terminal receipts, stopped
quota and runner binding are durable. The versioned `StockIdentityReceipt`
commits atomically with the original handle, and `LookupStockIdentityReceipt`
returns exactly that evidence to authorized recovery after a lost reply or
restart. The v1 handle payload and digest domain are unchanged; the identity
objects are additive journal schema with the same immutability triggers.

`StockDeleteBindingRead` joins the committed binding, the ledger's hold/cancel
state and independently authenticated current incarnation/ownership evidence
under one admitted read fence — a single read-only transaction over a
reconciled, fresh ledger that derives the original and the disposition from the
same snapshot and brackets the current read — for the read-only
`CheckStockDeleteHandle`. The join identifies the original runner only: it
holds on a same-name replacement, wrong scope, missing evidence or stale
authority, and it never enables live DELETE, releases a slot, or treats the
retained accounting record as proof that the instance and its storage are gone.
Because protected CREATE evidence does not yet retain an independently
authenticated physical incarnation generation, the durable subject's
`Generation` stays empty and every DELETE identity check holds today; the
protected native owner evidence producer owns that missing marker.

Schema 16 preserves all prior charges and closes readiness for fresh reconciliation.
SQLite backups retain stock provenance and validate it against plans, audit and
canonical dispatch references. Restoration does not activate execution. Missing
stock-origin history cannot be reinterpreted as legacy/prepared provenance.

## Deliberately not supplied

This ledger contract is not native sole-writer enforcement, a clean-domain proof,
a host agent, job-safe draining, retirement finalization or deployment approval.
The callback's trusted implementation must independently enforce immutable native
placement and exclusive host authority. Existing retirement remains blocked; this
change adds no physical deletion or capacity-release path. Disposable fake-backend
checks are not qualification of live GARM, Incus, hosts or running jobs.
