# Outstanding allocations

Open **Daily → Held allocations → Search all allocations** with operator read access. Select **held** for the failed, unknown and orphan runner states counted by the overview. Select **All states** for independent preparations, unconsumed grants (including expired grants), reserved lanes, inventory, reservations and persistent overhead. The two views are separate observations. Refresh before comparing.

Use an exact job, runner, repository, workflow, run or pool ID, or copy an original digest from a receipt. Numeric identifiers can overlap across categories. Confirm the entire job attempt and original before acting. Legacy identifiers and inventory keys have digest references. Age starts at the recorded lane reservation when available, otherwise at the retained charge record. Unattributed inventory has no creation time. The last ten reconciliation records describe the fleet. They never prove an individual release.

`GET /admin/api/v1/outstanding` accepts the normal TLS read credential and optional `identity`, `host`, `state` and `sort` (severity, age, cpu, ram, disk or runners). Totals cover all matches. The response contains up to 25 records. For the next page repeat the filters, supply the returned `revision` and increase `offset` by 25. Restart on HTTP 409. Unknown ages, unmatched lane links and unresolved charges are separate counts. A read failure or incomplete identity is never a zero balance. The local JSON download covers the displayed page and filtered totals with shortened references and no host, pool or job identity.

This read-only feature needs no migration. Reverting the service and matching console removes the view. Existing retirement authority, complete post-barrier inventory and original-specific proof remain mandatory.

## Follow a job across the ledger and archive

Select **View timeline** on a job or runner reservation, or open **Timeline**. The read-only `GET /admin/api/v1/timeline` accepts a `request` digest or all of `source`, `repository`, `workflow`, `run`, `attempt` and `job`. Use decimal identifiers without rounding. The console keeps these inputs in memory, filters by local time (exclusive upper bound), event and host, and can download the visible transitions without operator, host, job or policy identifiers.

The ledger reconstructs the exact retained assignment and original, including verified release evidence when available. The archive contributes up to one page of non-synthetic lifecycle observations. New captures preserve the configured job source separately from the collector. Older source-less observations remain context, including after restart. Repeated records with matching endpoints are marked as duplicates. Different endpoints for the same one-time transition require investigation. Missing stages and truncated sources remain explicit. A first queue sighting gives only a lower bound.

Incident transitions and the latest 128 policy and reconciliation events are contextual within an hour of the recorded span. Each source has an independent read time. Only retained evidence is available. An absent transition never proves a job ended. The job-only listener has no timeline access. Remove the new console and endpoint together on rollback. Existing archive records remain unchanged, and new capture records add the optional `attempt_source` field.
