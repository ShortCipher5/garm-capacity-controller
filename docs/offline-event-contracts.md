# Synthetic provider event contracts

For an offline review on Linux with CGO and the pinned SQLite driver, use
`go run ./cmd/capacity-event-contracts`. It accepts no arguments or site
configuration. Each adapter gets a private temporary SQLite ledger. Keep the
JSON array along with the source commit and fixture revision. Treat all cases
as simulated, including those with no compatibility findings.

The existing ledger supplies the baseline. Each case admits two distinct
originals and reads `BaselineCharged`. The report adds event evidence, collects
fresh inventory under a second durable reconciliation barrier and reads
`Charged` from the same ledger. Both charges must remain. `BarrierClosed`
describes only this disposable database. No event is written into an
operational archive. The suite neither grants nor tests provisioning.

## Reading the comparison

Version 1 requires an original creation observation, registration, assignment,
job completion, assignment fence and retirement receipt in increasing order
of occurrence. All carry the same repository, run, job, attempt, request,
registration and provider incarnation for that obligation. The producer and
event ID identify a delivery across retries. Only stage spelling and delivery
time may vary on replay. An identity conflict quarantines both variants.
`Observed` lists direct facts. `Unverified` includes missing facts and dependent
promises whose prerequisites failed. `Review` records source, identity,
numeric source version and a bounded reason.

Expected contrasts for the owner to verify follow. These are regression
expectations. Execution and independent review remain deferred.

| Fixture | Expected difference from complete |
| --- | --- |
| complete | Both attempt histories complete despite late first completion and one normalized duplicate |
| partial | Retry still needs completion, assignment fence and retirement |
| unknown-version | Version 9 retirement rejected, retry retirement unverified |
| divergent | Conflicting registration on first assignment, downstream promises unverified |
| missing-middle | Pages 1 and 3 received, page 2 missing, reconciliation blocked |
| still-present | Listed retry incarnation contradicts retirement and requires review |

Each inventory page binds the exact fresh fence, one snapshot ID and a
consistent total of at most 32 pages. The JSON omits fence nonces. Failed
coverage discards the whole collection. A complete list still cannot prove
physical absence. Even a complete sequence lacks independent physical and
release authority. Keep [physical retirement](retirement-safety-hold.md),
installed acceptance and live provisioning on hold under #53, #904 and #948.
