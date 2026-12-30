# Offline producer and alert comparison

Use `node scripts/telemetry-review.mjs < scripts/telemetry.json` with a
disposable stream in ingestion order. This complements the [incident
replay](incident-replay/README.md). No exporter or notification is enabled.
Each role has an independent numeric event sequence. Times are integer
seconds, and labels cover half-open intervals. The observer is the alert
source. A negative lag indicates possible clock skew. Positive lag measures
end-to-end delay and cannot isolate network time. Lag totals include late
events. Delayed counts are a subset of accepted events. The five exclusive
totals account for every input. Series are fixed by role and counter.

Compare immediate and sustained thresholds on the same revision. An active
alert persists through gaps until a fresh newer observation clears it.
A gap interrupts pending evidence. Misses and repeated openings are counted
per labeled interval, and notice delays are measured from its start.
These synthetic comparisons do not select production thresholds.
