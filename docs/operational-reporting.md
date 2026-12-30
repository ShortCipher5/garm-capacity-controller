# Operational reporting

Reporting is optional on the active writer's fleet dashboard. Add a `reporting` object to that dashboard's configuration. Set `directory` to a dedicated, private absolute directory owned by the writer with mode 0700 and writable in the service sandbox. Choose `interval_seconds` from 30 through 86400, `timeout_seconds` from 1 through 60 and below the interval, and `retain` from 1 through 512. A 60 second interval, 10 second timeout and 240 retained samples give about four hours of history. Removing the object on restart stops scheduling and disables the metrics endpoint. Leave existing private reports in custody.

A single cancellable worker reads the ledger in one read-only transaction, samples the separately authorized queue view and rechecks the active writer before atomic publication. No reporting transaction changes admission state. Each run replaces a bounded 1 MiB history file after syncing its contents. Only one publisher may own the directory. A verified site match and increasing timestamps are required to resume. Missed intervals coalesce. Startup records remain historical until the next successful run. A failed run preserves the prior history and exposes an error category. Review **Reports** for read-time freshness, age, failures and the last attempt. The history and the queue carry separate timestamps.

Use the authenticated operator TLS listener for GET `/admin/api/v1/reports` (JSON) and GET `/admin/api/v1/metrics` (Prometheus text). Keep the existing read credential in the scraper's private configuration. Do not publish the listener externally. No metric has unbounded labels. The prefix is `garm_capacity_`.

* `report_fresh`, `report_error` and `report_lag_seconds` are gauges. The latter requires a publication. Stale reports suppress operational samples.
* `admitted_total`, `reconciliations_total` and `reconciliation_conflicts_total` count durable DIR reservations, completed reconciliations and incarnation conflicts in the ledger.
* `refused_requests` counts distinct retained refusals in the current generation over 24 hours, capped at 128. It is a gauge. An absent journal yields `refusals_available 0` and no count.
* Charged allocation gauges use slots, CPU millicores, memory bytes and disk bytes. `held_slots` covers failed, unknown and orphan charges. `recovery_candidates` counts allocations awaiting evidence or retirement.
* `waiting_jobs` and `queue_partial` are gauges for the observed subset. A missing or expired reading yields `queue_available 0` and suppresses these gauges. No zero sample is synthesized.

The worker never provisions, drains or releases anything. Its history is disposable for control-plane recovery. Do not use a report as a ledger backup or evidence of resource absence.

## Queue start windows

Enable reporting alongside the approved DIR job history reader and the stock lane decision archive. A 30 second interval is useful when decisions have short leases. Read job timing in **Queue**. Open **Start estimates and accuracy** to refresh the published view, also available at authenticated GET `/admin/api/v1/forecasts`. Individual queued job details show the same estimate. The job-only listener cannot read fleet reports.

The range is additional seconds at the stated observation time. An observed lower bound on elapsed waiting remains a lower bound. One commissioned, unsuspended host and pool must match a current stock decision, approved source, repository, workflow and ledger policy. Unknown route evidence, inventory, retirement, competing work or incomplete history can withhold an estimate. New placements still need full live revalidation and atomic admission.

The worker models two schedules with empirical low and high durations. It uses at least three distinct successful run attempts on the same host, workflow and profile revision with a known lane reservation, execution and release. Higher confidence requires ten and at least 80 percent coverage. The range is descriptive and has no guaranteed coverage. Running jobs consume capacity until their projected remaining runtime and retirement elapse. Overdue or unmatched originals stay charged. An outstanding preparation uses its own observed duration history. At each simulated release, the forecast reranks fitting jobs using the planner’s group priority, weighted dominant resource shares and queue target precedence. A busy lane does not delay independent work. The model uses observed queue age and treats enabled promotion rules as activating priority aging. Stock creation times and live lender repayment order can differ. The model applies fleet, host, group, profile, repository, pool and lane limits, with a 24 hour horizon. The two schedules are detached copies.

Candidates match source, repository, workflow, host, profile and revision before filtering. Count each candidate once. Exclude unsuccessful conclusions first, then missing timing, missing retirement and invalid ordering or spans over seven days. Each run attempt contributes the eligible sibling with the lexicographically smallest job ID, with ties ordered by setup, execution and retirement. Count further copies of an ID as duplicates and the first occurrence of each remaining ID as a sibling. Retries get their own sample. Job details show these aggregate exclusions and retain known elapsed wait even with fewer than three samples.

The first supported forecast per exact attempt and job is retained in the private `forecasts.v1.json` file, up to 4096 pairs and 4 MiB. Accuracy groups by source, repository, workflow, profile and revision. The numerator counts actual starts inside the interval. Mean absolute error compares the interval midpoint to the observed start. Skipped, cancelled without an observed start, inconsistent or still unobserved after a day count as censored. Missing evidence is pending through exactly 24 hours. A cancellation without a start or a skip censors immediately. A valid delayed start at or after prediction and at or before observation resolves missing or cancelled evidence. Corrected is the subset of completed observations previously censored. Equal starts are idempotent across reload. A malformed, future, pre-prediction or different second start, or a start for a skipped job, permanently censors that retained pair as conflicting. Conflicts are a subset of censored and remove any previously completed result from accuracy. Neither corrections nor later predictions move the original observation time. Pending and censored observations stay out of completed accuracy.

## Recurring investment study

Enable `reporting.planning` on the fleet dashboard with guarded DIR job history. **Reports → Read published reports** includes dated comparisons and JSON export. This simulation is independent of the synthetic investment example. There is no purchasing or provisioning endpoint.

| Field | Meaning |
| --- | --- |
| `target_seconds` | Maximum queue-to-start wait, 1–86400 seconds |
| `duplicate_host`, `withdraw_host`, `maintenance_host` | Enabled host IDs. Use a different maintenance host from the withdrawal candidate. The name `proposed-duplicate` is reserved in the model. |
| `currency`, `monthly_cents` | Three uppercase letters and a map of every host ID to its monthly cost in hundredths of that currency |
| `addition_cents`, `budget_cents` | Additional monthly cost of the duplicate and total monthly budget in the same units |
| `valid_until` | RFC3339 expiration of the financial inputs |
| `representative_demand` | Set true only after verifying that the authorized subset represents the fleet and covers peak periods |

The single reporting worker retains the latest snapshot per UTC hour for up to eight populated hours or the smaller configured retention count. The private site-bound `planning.v1.json` file is capped at 1 MiB. It also keeps up to 128 exact queue timestamps, reused only for the same currently recorded source, repository, workflow, run, attempt, job, runner, start and mapping revision. Removing the option stops analysis. The existing reports remain private historical records.

Every scenario uses one ordered demand digest for the last seven days. Replay accepts at most 64 hosts, 64 scopes and 256 current charges. It retains real charges throughout the simulation, then places fitting work in arrival order at each arrival or release, including measured setup, execution and retirement. Unknown arrivals may use a first observation as a lower bound and count as gaps. Missing durations are excluded. Pending work is reported separately. Active configuration, approved workflow routes, host eligibility, group and repository limits and lane occupancy constrain the model. Stock label matching at a future time cannot be guaranteed.

- Current capacity prefers the historical pool among equal shapes. Spread prefers fewer charged slots. Smaller profiles use available authorized routes only when measured CPU, memory and disk peaks leave 20% headroom. A zero resize count means no substitution occurred.
- Addition copies the named host and its pool templates under unchanged shared ceilings, assuming immediate availability. Removal excludes the selected host. Maintenance removes another named host in a separate stress run. Slower execution adds 20% runtime independently.
- P95 includes served jobs only. Late and unserved counts are disjoint. The free-slot minimum is a scalar upper bound on headroom. Other resource limits can still prevent placement.
- Execution cost uses a 30-day month, uniform per-slot rates and measured execution seconds rounded down to cents per job. Unsuccessful attempts take precedence over successful retry and first-success categories. Unattributed cost includes setup, retirement, unused time, missing samples and rounding. Idle and held monthly rates project the current snapshot separately. They cannot be added to the execution totals.

Advice requires representative, fresh, complete evidence, at least 30 completions on five UTC days, no unresolved demand, current prices and a budget. The least expensive option must clear the target during normal, maintenance and slower runs and remain affordable at 20% higher prices. An addition also needs misses on three separate days both observed and modeled on current capacity. Treat all results as inputs to a review. Old reports describe conditions at publication.

## Host forecasts

Open **Host forecasts** or GET `/admin/api/v1/host-forecasts` with the
fleet reader. The scheduled reports worker publishes a private site-bound
`pressure.v1.json` book (32 MiB, up to 128 hosts and 1024 series). Use a
report interval of one or two minutes. The forecast expires within three
minutes. The report requires signed counters with boot identity and a
healthy enabled host. Compare only peers with the same online CPU count,
memory, root size, admission budget, fair-use policy and profile mix.

Root free inodes have an absolute floor of 10,000. The alarm levels are
90% for root, matched runner storage bytes and inodes, measured profile
scratch peaks, host non-idle CPU and memory use, 10% for memory stalls
and 300 seconds for reservation to start or completion to release.
Managed CPU is a measured boundary rate. Other CPU includes host work
and other tenants and may include wait or steal. No unused share is
attributed to a particular tenant. Root space cannot stand in for runner
storage. Missing counters and feed gaps stay unknown.

The recent model needs at least six readings spanning twenty minutes and
uses median pairwise slopes at least ten minutes apart. Weekly changes
compare the matching UTC hour with one and six hours later in two or
three prior weeks. Only earlier publications train the model. The
10th–90th percentile range describes alternative slopes, without a
statistical confidence guarantee. Leading pressure is the greatest
projected relative threshold excess with precedence for sustained alarms.

Each series scores one non-overlapping origin per model and horizon
against subsequent readings. The first crossing supplies lead time.
The first observation at or within fifteen minutes after the horizon
supplies absolute endpoint error. Gaps over twenty minutes, maintenance,
counter regression, boot or capacity changes censor pending outcomes
and reset training and warning eligibility. Scores retain historical
misses. Two independent high projections at least four minutes apart
are required for a local incident. Even the lower estimate must cross,
with at least four scored windows, two hits, three hits per false alarm
and two hits per miss since reset. Unobserved series cannot clear an
alarm. A supported upper estimate below threshold allows recovery.
Existing incident mute, maintenance and deduplication policy applies.
No cleanup or placement change follows a warning.

Synthetic review examples

* At 84% with steady two-point hourly growth, the six-hour projection
  reaches 96% and crosses in three hours. A warning still needs history.
* A release spike followed by a decline widens the range. A predicted
  crossing that never occurs adds one false alarm at the horizon.
* Restarting during maintenance censors the pending evaluation. A prior
  missed crossing remains in the miss count with its observation time.
* A peer with twice the memory is excluded even if its free percentage
  matches. Compare exact profiles and verify attribution first.

## Scheduled summaries

Add a `summaries` list under reporting. Start with a local preview.

```json
[{"period":"daily","zone":"UTC","hour":6,"scope":"fleet","audience":"operators","mode":"preview","retain":14}]
```

Use daily, weekly (Monday) or monthly (first day). An IANA zone sets midnight boundaries and publication hour. A repeated hour fires at the first occurrence, a skipped hour at the next available minute. The next successful sample catches up the last three closed windows, including first enablement. Older gaps stay missing. Use the exact `repository/<uuid>` for team scope. Configure at most 16 distinct scope and cadence pairs with 3–64 revisions each, at most 512 total.

Open **Scheduled summaries** on management, inspect the preview and copy its schedule digest into `review` before changing `mode` to `enabled`. The private site book must also contain that preview. Re-preview after changing parameters. Cancel with `cancelled` to keep existing editions and withdraw pending notices. Removing an entry retires its history at the next publication with other schedules configured. Keep the book in private custody. Interrupted writes preserve the previous complete edition. Overflow (16 MiB, 36,000 job records or 10,000 incidents) stops publication and raises an error. Sample more often than hourly for meaningful coverage.

Read or export at `/admin/api/v1/summaries` with GET or POST `{}`. A repository certificate sees only its grant, excluding previews. The audience selects distribution. To request notices, preview with both `recipient` and the approved `principal_sha256`. Separately approve a report destination matching recipient, audience and schedule review. Only the fleet operator for fleet or the currently enrolled repository administrator for their own scope qualifies. Revocation before dispatch removes the candidate. No external link, subject identifier or attachment is included. Never configure delivery as part of a rehearsal.

### Synthetic review

* After a missed 06:00 run the next sample at 07:20 publishes yesterday once. 18 of 24 hourly snapshots show 58% sampled charged slots and two outstanding at last observation. Of 40 non-cancelled completions two failed. Three of 30 attempts were retries. Of 36 timed jobs p95 was 82 seconds. Four of 30 evaluated waits breached. Missing trust, targets and hours suppress comparison.
* A UTC monthly review has 698 of 720 hourly samples and five unpriced segments. Cost is unavailable. A late verified price correction fills the month at 125,000,000 micros. The new edition references the prior digest. Missing hours still suppress comparisons. Fleet incidents count openings and recoveries in the window. Trust counts exceptions or expiry within 14 days. Review workflow, chargeback and fleet evidence for the indicated interval.
* An unchanged pass reuses the saved edition. The outbox key binds revision and approved destination. Only the latest revision per period qualifies for 24 hours. A revoked grant produces no candidate even on retry. An uncertain send remains subject to the delivery journal's review rules. The newest three windows take priority, then recent publications including corrections.

Counts reflect observed subsets. Differences require matching schedule, policy, duration, currency, target and timestamp coverage with no detected gaps. A missing denominator is unavailable. A zero count reports observations only.

See the [offline queue comparison](queue-model-review.md) for the projection assumptions, omission accounting and sensitivity replay.
