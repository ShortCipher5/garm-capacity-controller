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
journal. It reports a captured UUID with POST validation unproven, no recorded
UUID in the complete local trace, or unverified history. It does not return
the UUID, acknowledge a write, clear the hold, authorize a read of a guessed
target, or enable any pool. It rechecks the original pathname and refuses
busy, contradictory or out-of-budget history rather than relying on a
truncated audit scan. It does not prove that an operation was not sent.

Do not try to recover an old CREATE by assuming the capture was valid. A future
recovery producer would need to durably distinguish a validated original POST
response from an unvalidated capture before any independently scoped readback.
The trace issues no request or write, and no operator route is installed.
