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
