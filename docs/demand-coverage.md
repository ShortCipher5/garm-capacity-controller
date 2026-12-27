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

## Fleet playback

The fleet reader can open **Fleet playback** at `#playback`. GET
`/admin/api/v1/playback` supplies an index and the latest checkpoint.
Pass the returned scope and frame digest together to seek. A saved link
contains only those digests and an event offset. Current authentication,
site, generation and retained membership are checked on each read. A
missing position returns a conflict. No earlier state is synthesized.

The reporting worker stores a site-bound chain of complete projections
in its private directory. Checkpoints are bounded to 1 MiB, 512 job
identities, 1024 charges and 1024 displayed events. Retention uses the
configured report count and a 32 MiB ceiling. Archive collection reads
up to four non-synthetic pages and marks gaps. Sequence and source break
ties after observation and occurrence time. Known state changes at report
boundaries. Previous and next event inspect evidence within each batch
without inventing intermediate snapshots. Select the first and last
checkpoint, scrub, or focus the playback area and use arrows and space.
Job and original keys filter the supporting evidence. Export contains
pseudonyms, measurements and decisions without operator notes or links.

Simulation is precomputed at capture with the same impact model on both
sides. It compares recorded placement policy with balanced, best-fit
and sole-fit preservation on up to 64 observed queued jobs arriving
together. Each needs an approved route and at least three comparable
earlier completions. The lower-decile setup, execution and retirement
assumptions stay fixed. Running, reserved, ambiguous and held charges
are retained. Missing routes, already reserved work and unsupported
sharing scenarios contribute omissions. Neither replay nor export can
apply policy, provision resources or withdraw a charge.

For a synthetic seek, A shows queued job J and one held slot. B arrives
after a missing batch and a writer restart. J is absent from the feed
and becomes unknown. C contains a cancellation that occurred before B
but was observed after B. Seeking back to B still shows unknown. D has
the next policy revision and the same held slot. If two other waiting
jobs change order in the balanced simulation, compare the wait deltas
with their recorded-policy estimates. The checkpoint, late event and
held slot remain unchanged.
