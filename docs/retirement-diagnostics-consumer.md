# Read-only post-delete diagnostics

After a canonical successful DELETE, the retirement service separately requests a fresh pinned-owner retained-observation report. The consumer requires the exact immutable DELETE receipt and enrolled native host identity, and checks that the canonical host binding did not change during the bounded read.

`RetainedDiagnosticsAvailable` and `RetainedDiagnosticsUnavailable` are last-cycle counters, separate from `OperationsCompleted`. Missing, expired, mismatched or unreachable evidence does not reverse a completed native operation, authorize another mutation, establish physical release, or reduce charged capacity. Unknown native outcomes are not eligible for this read. Reports are not persisted as lifecycle authority and are re-observed on later cycles/restart.

Production runtime refusal remains unchanged. TLS/SQLite protocol-double tests exercise correct and wrong-incarnation reports, restart and retained charges. They do not qualify actual kernel/ZFS reclamation or activate production.

## Exact installed evidence boundary

The owner's read-only retained observation now binds the terminal DELETE's
dataset and GUID to the original pre-START lifetime retained by the full-pool
reclamation collector. Its observed dataset must be a descendant of the same
exclusive root name and GUID as the accounting observation. A missing or
substituted dataset, root drift, expired read, nonterminal DELETE, or lost
original file handles remains unqualified. A new owner cannot reconstruct
these handles after a restart from names or audit rows.

For an installed disposable qualification, record the immutable build and
native/runtime revisions, then exercise one real, naturally exhausted,
one-job runner with assignment closure and independent no-restart fencing.
Before START retain the original instance UUID, PID namespace and owned
dataset/root GUIDs. After exact successful STOP and DELETE, verify the existing
owner collector on those retained handles, not substitute names or test JSON.
Treat an unavailable GitHub assignment frontier, surviving process/storage,
owner restart, unsupported backend, or mismatched incarnation as negative
qualification. Run a two-repository, cap-one scenario: B remains pending until
A's charged resources satisfy all gates, then the same committed release may
be replayed or reopened without producing a second credit.

The new check strengthens the installed physical-observation input only.
Neither the current namespace check nor a terminal Actions job proves a Forge
assignment frontier; the scheduler's positive no-restart boundary still must
be installed and qualified. This slice adds no positive scheduler attestation,
new evidence-source registration, STOP/DELETE permission, or release. It does
not mandate ZFS for other backends. The existing collector for this experimental
capsule is ZFS-specific; other backends need their own independently qualified
proof rather than inferred reclamation.
