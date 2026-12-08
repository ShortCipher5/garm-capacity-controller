# Inspect an interrupted disabled-pool creation

An initial GARM repository pool CREATE can return a UUID even when its POST
representation fails the stock or native validation. The journal captures
that UUID before attempting the independent disabled readback. An interrupted
`disabled_pool_uuid_received` is therefore **not** a validated POST
acknowledgement. Old records do not distinguish malformed POST responses from
validated POST responses that subsequently lost their readback. An ordinary
GET of the repository or pool cannot fill that gap or justify replay.

Generic reconciliation now admits only the original canonical repository
balancer intent: the before and desired rows must keep the exact identity,
repository fields, and fingerprint, and only select an allowed balancer. Any
other repository record is refused before a settings GET or audit append. An old `observed_other` event from the generic
read is ignored as non-evidence when inspecting a complete CREATE trace.

The uninstalled `InspectPendingDisabledPoolCreate` diagnostic can classify one
independently selected request and repository using the committed read-only
journal. It reports no recorded UUID, a captured UUID with POST validation
unproven, an originally validated POST with disabled readback unconfirmed,
or unverified history. It does not return the UUID, confirm a write, clear a
hold, authorize a source read, replay a request or enable any pool. It
rechecks the original pathname and refuses busy, contradictory or
out-of-budget history rather than relying on a truncated audit scan.
An absent UUID or validation marker does not prove an operation was not sent.

A new CREATE on the concrete configured GARM management client can record
`disabled_pool_original_post_validated_v1` in the same transaction as
its UUID capture, before the separate disabled GET. It is recorded only when
the original response passed validation for the same client, exact pool UUID
and repository, prior repository fingerprint and canonical disabled
specification. Conflicting or failed persistence leaves the original request
held and prevents the GET. Older UUID captures cannot be upgraded from matching
GET results; the marker is never backfilled. The original journal schema,
capture/status payloads and ordinary successful disabled GET/confirmation
remain unchanged.

The validated POST marker is a local observation of that response, not a stock
GARM durable idempotency receipt or evidence that the pool is currently
disabled. It is not used by activation, admission, write replay or installed
recovery, and no operator route is added. The local trace confers no authority.
