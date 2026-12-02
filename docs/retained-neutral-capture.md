# Local two-phase neutral allocation capture (not activated)

The optional native owner helper binds one slot per existing canonical native
execution. It accepts only the retained process-local workload handle and
the corroborated protected launch receipt for the same resource, policy,
manifest, boot ID and init start ticks. Both must be current before and after
the sampler opens. A conflicting or failed setup consumes the slot; no
second claim, name-based adoption, process restart reconstruction or disk
serialization is permitted.

The sampler owns a bounded two-hour lifetime independent of any HTTP
request. Setup refuses if that lifetime or its monotonic budget expires before
the original holder is returned. Its expiry timer is installed while locked,
so even an immediate callback cannot race the holder. The sampler closes its
duplicated descriptor when the original epoch is lost and cannot use old samples to backdate a custody grant. The existing
retirement flow is untouched. A future owner integration may call the
seal helper while the same guest is positively current, **before**
initiating the existing guarded STOP, without creating or advancing STOP.
Truncation, clock discontinuity, loss of the original handle, clean-stop
ambiguity, or expiry produces unavailable, not a synthetic result.

A properly sealed, neutral series is retained only in the original owner's
memory, expires within two minutes (never beyond the original capture
deadline), and can be transferred exactly once locally after the exact
owner's guarded STOP settles successfully. Early reads while STOP is merely
pending produce no measurements; a wrong/failed STOP, resource replacement
or an already attempted DELETE cannot release a series. A successful
transfer contains the original launch identity and neutral samples, not a
job key, job timeline, metrics summary, or permission to publish or release
capacity. It does not extend or reopen the original launch receipt.

No automatic START, sampling registration, STOP, daemon transport, publishing
path, or new credential/host permissions are added. This state machine must
still be reached through an authenticated handoff from the real controller
ledger and qualified on an installed disposable capsule. Scope checks and
local fixture tests do not prove which job a Worker accepted. The eventual
advisory display must still use independently authenticated exact GitHub
timing and the distinct whole-allocation reducer; do not call the neutral
series job-only measurements.
