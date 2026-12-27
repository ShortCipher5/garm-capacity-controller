# Demand outside completed jobs

Select the synthetic source in **Scheduling and lifecycle archive → Demand
beyond completed jobs**. Review the 1, 7, 14 or 30 day window ending at the
archive read. Each repository and provider job ID identifies an attempt.
A retry must have a distinct job ID and the same run with a later attempt
number. Missing numbers stay unknown. Do not collapse matrix legs.

Record exact arrivals as `queued`, sightings as `queue_observed` and
explicit terminal events as `unserved`, `cancelled` or `superseded`.
They require repository and job identity. Keep inferred observations out
of counts. A queue sighting provides evidence of demand without proving
arrival time. No terminal event means last seen waiting or started, without
proof of current state. Conflicts go to unknown.

## Hand-worked seven-day example for #1026

Baseline de3a2c8f. Within one synthetic week, repository A has these records.

| Original | Evidence | Outcome counted |
| --- | --- | --- |
| 1 | Queued, start, success after 60 s | Started |
| 2 | Queued, start, failure after 40 s | Started |
| 3 | Retry of 2, queued, start, success after 50 s | Started, retry |
| 4 | Queued, cancelled before start | Cancelled |
| 5 | Queued, superseded before start | Superseded |
| 6 | Queued, no further observation | Waiting |
| 7 | Queued, explicit no service | Unserved |
| 8 | Reservation alone, attempt absent | Unknown |

Expected projection by source review is seven exact arrivals out of eight,
six first attempts, one retry and one unknown. Three completion events give
150 seconds of observed execution. The recorded lower scenario has three
starts. The upper has six possible starts including waiting, unserved and
unknown work. Neither counts a full cancelled run. Adding repository B with
two exact arrivals both unserved changes its range from zero to two despite
no completions. Buying for the three completions alone could overlook a
missing route for B. Investigate eligibility and history first.

An overlapping outage, partial pages, a filter suppressing lifecycle records,
removed events, insufficient retention, missing attempts or absent arrivals
limit the interpretation. Unrecorded arrivals cannot be bounded by these
scenarios. No planning result is permission to change a policy or buy a host.
