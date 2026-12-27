# The cost of one prepared original

Use **Scheduling and lifecycle archive → Hourly preparation and displaced
wait**. Keep [stock idle eligibility](stock-idle-eligibility.md) separate.
The historical view splits closed standby intervals by UTC hour and
reports resource time for the entire recorded size. Queue evidence and
creation latency are grouped by repository, host, profile and revision.
Hits, misses and unused returns require explicit evidence. Missing hours,
open intervals, overlapping preparations or unusable sizes cannot supply
a saving. Compare [host cost](runner-cost.md) and [arrival coverage](demand-coverage.md)
over the same day before pricing an improvement.

## One synthetic day for #955 and #1025

Hand-worked on f0e6ca55 plus the study changes. Use one guarded lane with
one eligible workflow for A and a competing B workflow on the same slot.
There is no stock idle in this comparison. Hold other hours unknown.
The default is zero. In the alternative the one prepared slot costs one
core, two GiB RAM and ten GiB disk from the beginning of each cycle.
The assumption of a 25-second cold penalty applies to A only. B uses a
separate eligible path with a five-second duration including startup.

| Window | Events with one prepared original | Comparison with zero |
| --- | --- | --- |
| Busy, 09 UTC | Start cycles at 0, 120 and 240 seconds. B arrives at +2, A at +10. A consumes the exact original, finishes at +20 and B starts at +20. | Without preparation B runs +2 to +7. A starts at +35. Three hits save 75 s for A and delay B by 54 s. |
| Quiet, 02 UTC | B arrives at +2. A's unused original returns with proof at +90. B runs +90 to +95. A misses at +100 and starts at +125. | B would finish at +7. A starts at +125 in both cases. One unused preparation costs B 88 s. |

Busy standby totals 30 core seconds, 60 GiB seconds of RAM and 300 GiB
seconds of disk. Quiet standby consumes 90, 180 and 900 respectively.
The cost sheet in USD may be used to choose a value for standby time.
At a price of 0.2 wait seconds per standby second, busy net benefit is
75 − 54 − 6 = 15 seconds. Quiet net is −106 seconds. For standby prices
from zero through one the busy threshold ranges from 18 to 28 seconds
saved per hit. Quiet has no finite threshold because there is no hit.
For a 25-second saving, keep preparation off when the price is at least
0.7 or B cannot tolerate the additional wait. No observed saving or site
qualification follows from these assumptions.

## One-window predictive preparation

No prediction is configured by default. The private fleet dashboard's
`prediction` object names one commissioned active DIR pool and one
decimal workflow ID string. Set `mode` to `observe`, `recommend` or
`automatic`, `zone` to an IANA time zone, `days` to permitted local
weekdays (Sunday zero) and `standby_seconds` to 60–1800. Optional
`schedule_minute` is 0–1439. Omission learns the strongest local quarter
hour. A fixed preparation or warm idle target excludes prediction. Keep
stock registration and idle policy separate.

Review `#prediction` with the management certificate and token.
GET `/admin/api/v1/prediction` returns the same scope, decision, time
bounds, cost and outcome evidence. Automatic mode still needs an explicit
POST with generation, a new operation digest, action approve and the
returned review digest as binding. Each vote covers one future occurrence
within seven days. POST stop with a fresh operation and current generation
to revoke it. The original owner handles any outstanding preparation.
The writer evaluates fresh evidence every ten seconds. The in-memory
request expires within 30 seconds and must be rebuilt after restart.

Count at most one successful first attempt per independent run with exact
queue and reservation times on the matching host and profile revision.
Consider at most 28 days and the seven latest completed schedule windows.
For a declared schedule use a seven-minute tolerance. Use local calendar
days, skip nonexistent clock times and select one occurrence in a repeated
hour. Missing intervals count against the forecast. Show a 95% Wilson
range over observed schedule opportunities. Require three hits, at least
half the opportunities and a hit in the last two. Missing or limited
current history, fewer than three cold starts or three measured preparation
durations, route drift and unavailable pressure evidence withhold automation.
The lead uses upper preparation time plus 30 seconds, capped by abstention
above 30 minutes. New preparation stops at the peak. The unused original
can remain requested for the approved standby interval.

The allocator still checks queued work, matching templates, quota, pressure
and fresh stock evidence. No real job is created by prediction. The writer
rechecks the workflow allowlist, profile, generation, approval, time and
capacity in the admission transaction. The permanent preparation ID
identifies a single generation, lane, workflow and peak. A signed prepared
original can transfer once under the existing reservation transaction,
including to a different approved real workflow on the same lane. Count
such transfers separately. The original keeps its full charge on failure,
lost response or restart. A stop or timeout can only lead to a withdrawal
request. Verified owner release ends an unused interval.

Review the latest 128 preparation records for that pool. The recent
28-day counters separate exact workflow transfers, other transfers and
unused verified returns. Unused resource seconds include still-open
standby through the observation time. Median startup compares charged
reservation to start on comparable cold and transferred runs. The saving
is their difference times the number of observed prepared starts. Same-host
queue overlap is a conservative displacement signal. It can include
other constraints. Two or more misses matching or exceeding hits,
nonpositive saving after overlap or displacement with no savings evidence
suspends further requests.

For example, five first-attempt peaks at 09:00 across seven opportunities
can support a future window if a recent peak matched. Two consecutive
skips withhold the next request. A competing job arriving during the lead
takes priority over a new image. If an image already holds the slot,
an eligible matching job can consume it once, otherwise the allocator can
ask for withdrawal. A stale feed removes the planning request. If the
withdrawal reply is lost, the original remains charged in withdrawing
state until the exact signed evidence returns. No timer or missing row
proves absence.
