# Profile trials

Enable the fleet dashboard's optional `right_sizing` object with fields `mode`, `repository` (GARM ID), `workflow` (decimal string), `from_pool` and `to_pool` (commissioned IDs). This is a single explicit allowlist pair. Requires the management bearer, enrolled operator certificate, guarded job source, attributable CPU, memory, disk and risk counters, and writer access. Open `/#sizing` or GET `/admin/api/v1/sizing`.

- `metrics` presents historical measurements and exclusions.
- `recommend` adds eligible reductions in requested resources per matching placement. These estimates say nothing about billed savings.
- `trial` requires approval of the displayed evidence and automatic rollback. The controller changes only a temporary preference for future guarded DIR placements. An explicit workflow choice takes precedence. Both pools must already match the demand, be enabled and authorized on the same host, group, source, architecture and image. Only equally ranked direct fits can switch. Admission still checks the actual chosen resources under the normal atomic writer boundary.

Confidence is sufficient for a trial only with ten independent, successful, first-attempt runs of the same workflow, mapping revision and size, latest within seven days. The bounded history covers at most 64 jobs. Ambiguous or truncated histories block approval. Multiple jobs from one run cannot inflate confidence. Require three or more observations per job, known risk counters, no cadence gaps, at least 90% CPU time coverage after bracket allowance and memory and disk at every sample. Peaks include runner overhead. Interval CPU rates and sampled gauges can miss brief spikes. Keep at least 20% headroom in every dimension and reduce no dimension by more than half.

Approval compares the writer sequence again, records run IDs and advances the broker revision atomically. The supervisor checks about every 30 seconds and refreshes a 90-second permission only after successful review. A restart begins with no permission. A changed writer generation requires a new operator to end the old trial. Selection never rewrites running jobs, backing sizes, grant records or historical mappings.

The comparison group covers matching target-pool admissions since approval, including placements that might have chosen that pool anyway. This is a conservative regression check, not a causal estimate. Failure, throttling, OOM, disk risk, lost coverage or headroom, policy drift and baseline expiry stop the trial. After three independent completions a p95 duration increase above 25% also stops it. Rollback withdraws only that approval and leaves intervening policy edits intact. Use **Withdraw approved preference** to stop earlier. All trials end within 24 hours of eligibility even without supervision. Wait seven days from closure before approving another. Disable the option after recording the stop. No permanent promotion is implicit.

## Supervised scheduling policy trial

The management console at `#policy-trial` requires the operator certificate
and management access. Configure `fleet_dashboard.policy_trial` alongside
policy documents. Omission disables new trials. Set the following values.

| Field | Meaning |
| --- | --- |
| mode | `observe` displays counts, `recommend` adds comparisons, `automate` permits one explicitly approved trial |
| site, operator_fingerprint | Site digest from the policy export and enrolled operator leaf fingerprint |
| target_repository, cap_repository | Repository ID whose p95 must improve and repository whose cap may be reduced |
| fields | A subset of `weight`, `max_runners`, `placement` |
| maximum_delta, maximum_concurrent, rollback_limit | Each must be 1 |
| minimum_per_repository | 3–24 exact completed jobs in each hour per participating repository |
| cooldown_hours | 24–720 after withdrawal. The longer of old and new settings applies. |
| expires | UTC timestamp covering the entire next hour |

Weight rises one unit. A cap falls one slot only if every pool ceiling and
target still fits. Placement switches the fleet to balanced or from balanced
to best fit. Each proposal owns exactly one field. Baseline and subsequent
holdout each cover an hour ending at the latest observation. Use exact queue,
assignment, completion and release evidence for the same workflow, profile
and revision sets, within 25% sample volume variation. Limited, failed,
crossing, queued or in-flight cohorts withhold approval. Both independent
replays must improve the target, keep every job served without increasing
any wait and stay under 30 minutes. Recorded job keys identify the
contributing evidence. This is a model over observed jobs, with no causal
claim about unobserved demand.

Approval repeats the review and pins audit head, generation, site, policy,
profile set, workflow document and actor. No trial overlaps a sizing,
preparation, loan policy or applied team override. A ten-second supervisor
renews a lease for at most 35 seconds, bounded by source freshness and the
one-hour end. Writer decisions recheck the journal and exact policy.
No permanent policy field or running allocation is overwritten.

Stop on any failure above the holdout rate, any new workload or repository,
a wait at least 30 minutes or more than two minutes over the previous
maximum, p95 growth over the greater of 10 seconds or 10% after minimum
coverage, or less than 80% of expected completions per repository after
half an hour. Signed pressure warnings, holds, readings at 90%, stale
evidence or under 10% remaining CPU, memory or bounded disk also stop the
trial. A manual stop removes the lease immediately. Admission falls back
to the current permanent policy. Review the final sampled interval and
job counts before considering a separate document commit.

### Synthetic review

* With four matched jobs per repository per hour and p95 of 120 and
  115 seconds, modeled gains of 20 and 15 seconds without displacement
  allow approval. Four actual completions at p95 of 95 seconds with a
  stable neighbour are directional evidence. The trial still ends.
* If that neighbour's p95 goes from 60 to 85 seconds after the sample
  floor, withdrawal is due even if the target improves.
* A lost response during withdrawal calls for refreshing the approval ID.
  A committed stop remains visible. A restart with a monitoring record
  and no lease leaves the override inactive and requires review. No
  second approval can pass the open-record check.
* If a human edits weight during a placement trial, the changed binding
  prevents renewal. Review the current field and policy document, then
  acknowledge against that exact binding. A further edit invalidates
  acknowledgement. No old document is restored.
