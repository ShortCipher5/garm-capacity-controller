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

The worker models two schedules with empirical low and high durations. It uses at least three distinct successful run attempts on the same host, workflow and profile revision with a known lane reservation, execution and release. Higher confidence requires ten and at least 80 percent coverage. The range is descriptive and has no guaranteed coverage. Running jobs consume capacity until their projected remaining runtime and retirement elapse. Overdue or unmatched originals stay charged. An outstanding preparation uses its own observed duration history. Jobs aged at least 30 minutes take precedence, followed by priority and weighted runner share. The model applies fleet, host, group, profile, repository, pool and lane limits, with a 24 hour horizon. The two schedules are detached copies.

The first supported forecast per exact attempt and job is retained in the private `forecasts.v1.json` file, up to 4096 pairs and 4 MiB. Accuracy groups by source, repository, workflow, profile and revision. The numerator counts actual starts inside the interval. Mean absolute error compares the interval midpoint to the observed start. Skipped, cancelled without an observed start, inconsistent or still unobserved after a day count as censored. Late verified starts can resolve censored records. Pending and censored observations stay out of completed accuracy.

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

Every scenario uses one ordered demand digest for the last seven days. Replay accepts at most 64 hosts, 64 scopes and 256 current charges. It retains real charges throughout the simulation, then places observed arrivals in order, including measured setup, execution and retirement. Unknown arrivals may use a first observation as a lower bound and count as gaps. Missing durations are excluded. Pending work is reported separately. Active configuration, approved workflow routes, host eligibility, group and repository limits and lane occupancy constrain the model. Stock label matching at a future time cannot be guaranteed.

- Current capacity prefers the historical pool among equal shapes. Spread prefers fewer charged slots. Smaller profiles use available authorized routes only when measured CPU, memory and disk peaks leave 20% headroom. A zero resize count means no substitution occurred.
- Addition copies the named host and its pool templates under unchanged shared ceilings, assuming immediate availability. Removal excludes the selected host. Maintenance removes another named host in a separate stress run. Slower execution adds 20% runtime independently.
- P95 includes served jobs only. Late and unserved counts are disjoint. The free-slot minimum is a scalar upper bound on headroom. Other resource limits can still prevent placement.
- Execution cost uses a 30-day month, uniform per-slot rates and measured execution seconds rounded down to cents per job. Unsuccessful attempts take precedence over successful retry and first-success categories. Unattributed cost includes setup, retirement, unused time, missing samples and rounding. Idle and held monthly rates project the current snapshot separately. They cannot be added to the execution totals.

Advice requires representative, fresh, complete evidence, at least 30 completions on five UTC days, no unresolved demand, current prices and a budget. The least expensive option must clear the target during normal, maintenance and slower runs and remain affordable at 20% higher prices. An addition also needs misses on three separate days both observed and modeled on current capacity. Treat all results as inputs to a review. Old reports describe conditions at publication.
