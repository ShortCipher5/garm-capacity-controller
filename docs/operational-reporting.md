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
