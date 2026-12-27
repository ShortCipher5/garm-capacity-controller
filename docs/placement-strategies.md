# Comparing queued placement

Keep the saved strategy on Default and enable the existing DIR decision archive to collect shadow comparisons. Observation history shows the seven proposals per job and aggregates per repository and policy revision. Archive capture adds up to seven bounded planner passes on the same frozen input. The original deadline still applies. Review latency and missing records before opting in.

The weighted scheduler chooses eligible queued work first. Equivalent single-host templates must match the same job directly, at equal priority, group rank, share, requested size and profile within its repository. Reassignment paths retain their ordinary pool. A pool with multiple hosts compares only its fitting destinations. Warm capacity, prepared transfers and existing supply matching keep their existing rules.

| Strategy | Preference |
| --- | --- |
| Default | Existing pool order and host demand tie-break |
| First compatible | Lowest eligible host ID then pool ID |
| Best fit | Highest resulting dominant CPU, memory or disk utilization |
| Preserve sole fits | Fewest other demand-bearing pools losing their last host |
| Balanced | Lowest resulting dominant physical utilization |
| Shortest completion | Least estimated time from placement through startup and execution |
| Lowest cost | Least estimated cost per execution |

Reviewed pressure redirects preserve scarce capacity first. The new strategies settle ties by host then pool ID. Legacy tie-breaks remain unchanged. The same pre-placement queue wait applies to equivalent destinations. Use queue forecasts to assess delays separately.

## Estimate inputs and rollback

Edit Execution estimates under broker policy. Version 1 takes a single three-letter currency, one row per pool and host, exact size profile, expected seconds, cost in millionths and UTC expiry in Unix seconds. Use comparable measured samples and an explicit cost model. Zero cost is an explicit estimate. Expired or mismatched data cannot select a faster or cheaper route. If any queued candidate route lacks a usable estimate both estimate strategies fall back to the default rules for that pass. Remove stale estimates before detaching their pools. Older editors that omit the model retain its values.

Review candidate exclusions and actual observations before saving the desired strategy at the loaded revision. Read it back, especially after a lost response. To roll back, save Default or the prior strategy at the current revision. Clear estimates with an empty route list. No choice edits stock GARM, preempts a job, releases a charge or bypasses writer admission.

## Interpreting the comparison

Each comparison uses the same charged capacity, supply and pending claims, timestamp and demands. No counterfactual state carries into another round. Compare proposals per observed round, exact wait at proposal, jobs displaced relative to Default, aging risk and priced proposals. An aged job may have an in-flight runner. A proposal may never start. Missing arrivals, failed shadow passes, fallback, repeated demand and partial pages limit interpretation. Inspect the original decision and its proposed routes before drawing conclusions. Synthetic events stay separate.
