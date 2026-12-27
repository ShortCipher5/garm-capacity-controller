# Workflow and fleet health review

Base 6291e8cf, including the operator handoff. The changes in this revision extend the [archive](fleet-observations.md) with [opt-in producers](producers-983.md), retained original identities and comparison views. No producer or incident service was enabled on an installed site. Numeric examples use isolated synthetic observations. The timing, attribution, sizing, period, pressure and seasonal results below come from the local reporting functions. Journal traces and the two-host arithmetic are source walkthroughs. No automated suite or installed qualification was run.

## Attempt fixture

Use one repository R and workflow W. The following inputs describe the complete small example. Each row has a separate numeric job ID, original request and runner. Start job 1 at 2026-12-15 00:00 UTC. Start jobs 2–6 at 1,000-second intervals, then jobs 7–12 at 7,000 through 12,000 seconds. All readings are synthetic provider records. Sample each execution at ten equal intervals including both endpoints. CPU seconds go from 0 to 10 in steps of one. Illustrative sampled peaks are 600 mCPU, 1200 MiB RAM and 5000 MiB disk. The medium reservation is 2000 mCPU, 4096 MiB and 20480 MiB. The experiment varies the profile identity while keeping these comparison quotas fixed to isolate the observed changes.

| Jobs | Original identities | Expected and reported |
| --- | --- | --- |
| 1–6 | W v1 build / arm, medium revision 1, A, G, six independent runs | Six successful 100 s observations |
| 7–9 | Same definition, leg, host and group, attempts 2 of runs 1–3, small revision 1 | 80 s success, 120 s failure, 95 s with missing samples. Three reruns excluded from independent sizing |
| 10 | Run 1, W v1 lint / x64 on B, group J | Independent sibling, 30 s |
| 11 | Renamed definition W v2 build / arm, group J after move | Separate 30 s observation. G remains on older jobs |
| 12 | W v1 build, missing matrix identity | 30 s of unknown attribution |

The archive grouped 12 distinct job IDs into eight individually comparable, three excluded and one unknown. Minimum cohort sizes of one, six and seven leave eight, six and zero observations respectively. A renamed display label cannot join two revisions. Select a job under **Observed demand and coverage** to inspect exclusions. The exact server is a conservative match within the requested host class. A missing historical group stays unknown.

## Timing and sizing

Relative to execution start, queue at −50 s, reservation −48, start −45, guest ready −15, registration −10, available −8, assignment −2. Cleanup begins one second after completion, termination follows five seconds later and release two seconds later. Event sources appear beside their measurements.

| Job | Wait | Execution | Queue to completion | Charged |
| --- | ---: | ---: | ---: | ---: |
| 1 | 50 | 100 | 150 | 156 |
| 7 | 50 | 80 | 130 | 136 |
| 10 | 50 | 30 | 80 | 86 |

Compare medium jobs 1 and 10. Preparation accounts for 40 seconds in both. Investigate execution for 1 and startup for 10. These are distinct workloads. The guest interval of 30 seconds is inside preparation. Adding both inflates the total. No DIR registration sighting was supplied, so that interval was unavailable. Removing release leaves the elapsed execution intact and the final charge duration unknown. A registration before guest readiness flags an order conflict. A cancellation before execution has no observed execution duration. Use the timing-only rerun control to include later attempts.

| Decision | Previous | Proposal | Evidence |
| --- | --- | --- | --- |
| Review | Medium | 1000 / 2048 / 10240 | Five training runs and a later independent holdout fit 20% headroom. No speed prediction |
| Reject | Medium | 500 / 1024 / 4096 | Training peaks exceed the proposed limits |
| Review rollback | Medium | Small experiment | One measured successful pair was 20% faster with unchanged 50 s wait. The second failed and the third had no resource series. Only one pair contributed to the runtime change |

The experiment's RAM headroom is 2896 MiB under the recorded quota. A different quota must be observed independently. A failure or a slower execution above the selected tolerance prompts rollback review. Six runs, a 30-day lookback, 20% headroom, a 1.5× drift check and a 10% initial runtime tolerance are review assumptions. G05 and G14 provide no numeric production authorization. Obtain owner limits and repeated observations under the actual proposed quota, including cache, failure, pressure and queue effects, before recommending operational adoption. Continue measurement. Defer automatic optimization.

## Runner hours and reconciliation

Two adjacent one-day windows split 6500 seconds after the origin. W v1 build changed from 600 to 295 seconds with −600 volume, zero duration effect and +295 retries. Lint and v2 add 30 seconds each, and 30 seconds lack matrix attribution. The whole selection changes by −215 seconds, from 600 to 385. Failure seconds are a subset. For a monthly example, repeat the same six first runs in both windows, retain an earlier-only 30-second lint workflow, add the 30-second v2 and place the three retries in month two. The change from 630 to 925 seconds is entirely retries. Inspect previous outcomes and the linked policy before considering a resize. Neither a failed result nor a subsequent run proves why a retry was requested. Component arithmetic uses seconds before display rounding.

For a two-host UTC minute, consider A and B each executing 40 CPU seconds. A's job has a validated 10-second CPU delta inside host coverage and a 1200 MiB sampled peak. B's counter pair expired, its disk sample is absent and its retained request has a held interval without a release. The attributable CPU is 10 of 80, leaving 30 on A and 40 on B unattributed. B has no verified job CPU value. If A's single slot closes after 50 seconds, report 50 slot-seconds for A and unresolved for B. A held original still consumes budget. Never add peak RAM or disk across jobs. In **Where CPU time went**, select a period and historical group, then inspect its repository, workflow, attempt and host in the same UTC range. Missing group attribution stays separate. A filtered range can omit original endpoints.

## Storage and forecast

For A, keep 800 of 1000 units free on root and sample runner bytes and inodes every minute. One shared mount alias represents the same host, boot and device as the runner path. The gateway refuses duplicate device routes. Select one path. Root and runner readings are never additive.

| Minute | Runner bytes free | Inodes free | Interpretation |
| --- | ---: | ---: | --- |
| 0 | 1000 | 400 | Original starts |
| 1 | 900 | 300 | Burst |
| 2 | 800 | 200 | First three-point warning, two minutes to simulated inode exhaustion |
| 3 | 700 | 100 | Four-point estimate gives 420 s for bytes and 60 s for inodes. At a 10% floor inodes are already low |
| 4 | 600 | 0 | Extrapolated exhaustion if growth continues |

In an alternate ending the job retires at minute three but free space remains flat. The estimate stops. A matched job volume increase of 180 bytes through minute three leaves 120 bytes of apparent growth without attribution under a one-to-one allocation assumption. Physical sharing can invalidate that subtraction. No image sizes or deletion rights follow. At 400 seconds with no new samples both observed series were stale and had no forecast.

**Seasonal demand and warning accuracy** uses nine six-minute Monday windows, with a release burst in week six, a missing reading in week seven and maintenance in week eight. At 90%, each series yielded 14 paired held-out predictions. The unobserved 80,593 minute bins and one outage bin per series are excluded. No forecast spans a missing required training point. A flat inode series at 80% outside the release produced no false alarm.

| Gauge | Observed minutes at threshold or higher | Recent / weekly mean absolute error, points | Recent / weekly false alarms | Recent / weekly misses | Median warning lead |
| --- | ---: | ---: | ---: | ---: | --- |
| Bytes | 17 | 11.14 / 1.00 | 0 / 0 | 3 / 0 | Weekly 60 s, recent unavailable |
| Inodes | 1 | 4.00 / 2.00 | 0 / 0 | 1 / 1 | Neither detected the burst |
| Slots | 16 | 11.57 / 1.14 | 1 / 1 | 1 / 1 | 60 s on both |

Retain the simple method. Lower mean error did not consistently improve detection. Collect denser history before drawing operational conclusions. A sparse decision series describes sampled pressure only. No purchase, admission or cleanup follows.

## Local incident journal

Virtual clock walkthrough of the writer evaluator with one-minute intervals. Open and recovery records commit with the journal. Mutes only affect reminders. The [digest review](console-review/README.md) is separate.

| UTC | Input | Expected journal state from source review |
| --- | --- | --- |
| 09:00 | Browser closed, A low inodes, B saturated, two native failures one second apart | Separate host conditions and one repeated failure |
| 09:01 | Operator one acknowledges A and mutes for five minutes. A third operation is accepted | Original numbers retained, no recovery |
| 09:02 | A feed missing, B still busy. Operator two takes the handoff | A unknown, B active. No new opening |
| 09:03 | Journal write for A's improvement fails before rename | Sink unavailable. No committed recovery. Restore write access and obtain a fresh read |
| 09:04 | Restart with original journal and same audit sequences, fresh A healthy | A recovers once, B still open. No duplicate failure |
| 09:07 | New low inodes on A | New ID points to the earlier incident |
| 09:40 | Poll resumes with no terminal for the third operation | Collection gap and missing terminal. Aged-out failures remain unverified |
| 09:41 | Fresh contiguous success for that same operation after the gap | Terminal condition and failure burst clear. B remains open until fresh evidence |

The trace predicts zero false recoveries and zero duplicate openings on replay. The [earlier isolated restart fixture](https://github.com/ShortCipher5/garm-capacity-controller/blob/06421e038f8ffa714085434b52f12110051ea95f/internal/adminview/incident_continuity_linux_test.go) separates accepted and successful receipts. The current trace is a manual review, without a new process restart or fault injection. No external escalation.

For a recorded provisioning history and the offline replay command, see [monitor restarts](incident-replay/README.md).

## Workflow performance detail

Open **Compare this workflow** in delayed workflow review or visit
`#workflow-detail` through team access. The managed endpoint
`/admin/api/v1/workflow-detail` accepts GET for the observed selection or
POST with an optional JSON filter containing source, repository (numeric ID
as a string), workflow (definition ID), host, revision (profile sequence),
from and until (RFC 3339). Use up to 31 days. The default spans the last 30
days of available evidence. Known starts belong to the half-open period.
For unmatched attempts use the observation instant through the cutoff.
A host or revision filter excludes unknown routes. Current authorization
is required again for export. Developers and repository administrators
see only their grant and a repository-specific host alias. Fleet operators
use management access. Select a contributor to expand its exact attempt.

The page separates initial and repeated attempts, matrix jobs, distinct
runs, observed cancellations and unmatched history. The success denominator
includes known successes and failures. The retry denominator counts distinct
attempts, independent of matrix width. A failed retry counts once toward
consumed charge time. Queue to reservation and reservation to execution
partition total wait. Creation authorization to observed start and observed
start to registration describe setup. Cleanup covers stop claim to verified
release. Missing endpoints stay unknown. CPU peaks require complete
counter coverage. RAM and disk peaks are sampled. Estimated cost uses
the current approved monthly price divided by 720 hours and host slots,
multiplied by observed charged hours. Missing rate, capacity or charge
duration withholds the estimate.

Matching requires a non-synthetic archive record with exact attempt source,
workflow, run, attempt, job, definition revision, logical job, matrix leg,
group, size revision, host and execution boundaries. A missing or ambiguous
leg stays outside performance claims. Each baseline digest pins the v1
matching rule, route and contributing sample. Within a route compare the
latest half (at most six) with up to six preceding independent runs. A
regression requires at least three on each side and the latest three all
above both prior median plus one second and 120% of median. Cross-route
comparisons use the latest six per route. Check mix changes and coverage
before proposing the independently authorized sizing review.

Synthetic examples use one eligible job per run.

* A larger size takes 70 instead of 100 seconds in six independent runs
  per route, with 12/12 successes and 0/12 retries. At 0.002 versus
  0.001 currency units per charged second and 20 seconds overhead the
  larger route costs 0.18 versus 0.12 per job despite faster execution.
* Setup rises from 30 to 90 seconds in each of three recent runs against
  three prior runs at 30. Execution stays at 20 seconds with 6/6 successes
  and 0/6 retries. Inspect startup and registration first.
* One failure, one successful retry and one cancelled initial attempt give
  1/2 successes among known non-cancelled results and 1/3 retries. Missing
  matrix evidence and insufficient independent successes withhold a size
  comparison. No artifact acquisition is involved.
