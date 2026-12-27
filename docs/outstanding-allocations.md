# Outstanding allocations

Open **Daily → Held allocations → Search all allocations** with operator read access. Select **held** for the failed, unknown and orphan runner states counted by the overview. Select **All states** for independent preparations, unconsumed grants (including expired grants), reserved lanes, inventory, reservations and persistent overhead. The two views are separate observations. Refresh before comparing.

Use an exact job, runner, repository, workflow, run or pool ID, or copy an original digest from a receipt. Numeric identifiers can overlap across categories. Confirm the entire job attempt and original before acting. Legacy identifiers and inventory keys have digest references. Age starts at the recorded lane reservation when available, otherwise at the retained charge record. Unattributed inventory has no creation time. The last ten reconciliation records describe the fleet. They never prove an individual release.

`GET /admin/api/v1/outstanding` accepts the normal TLS read credential and optional `identity`, `host`, `state` and `sort` (severity, age, cpu, ram, disk or runners). Totals cover all matches. The response contains up to 25 records. For the next page repeat the filters, supply the returned `revision` and increase `offset` by 25. Restart on HTTP 409. Unknown ages, unmatched lane links and unresolved charges are separate counts. A read failure or incomplete identity is never a zero balance. The local JSON download covers the displayed page and filtered totals with shortened references and no host, pool or job identity.

This read-only feature needs no migration. Reverting the service and matching console removes the view. Existing retirement authority, complete post-barrier inventory and original-specific proof remain mandatory.
