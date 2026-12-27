# Reviewed fleet policy as code

Enable `policy_documents` on the writer fleet dashboard with management access configured. Open `/#fleet-document` using the enrolled operator client certificate and management token. The [team roles](team-access.md) have no implicit right to manage site policy. Disabling the endpoint leaves committed settings in effect.

## Version 1

Start from a normalized export. The document is a complete replacement. Keep operational secrets, trust material, registrations, stock credentials and ledger backups outside it.

| Field | Contract |
| --- | --- |
| version | Integer 1 |
| server_budgets | Map of commissioned server IDs to cpu_millis, ram_mib, disk_mib and runners. Cannot exceed commissioning limits. |
| profiles | Active catalog keyed by name with the same four fields and one runner per entry. CPU is a positive multiple of 1000. Removing an unreferenced entry deletes it. Retired names cannot be reused. |
| broker | Existing broker document with revision zero. The CAS revision travels separately. Preserve repository and pool IDs. Includes groups, subdivisions, quotas, [placement](placement-strategies.md) and [targets](queue-targets.md). |
| workflow_pools | Map of GARM repository UUID to a map of decimal workflow definition ID to commissioned pool UUID. Use an empty object for no overrides. Explicit operator preferences precede team preferences. |
| alerts | Optional object containing queue_seconds (1–86400), free_percent (1–99), stage_seconds (60–43200), temp_growth_mib (1–1073741824) and anomaly_percent (0 or 10–200). Requires the local incident monitor. Omission restores its installed thresholds. |

Budget and broker changes use the commissioned writer checks. Configuration cannot activate a stopped registration. Changing catalog dimensions leaves captured execution recipes and charges intact. Workflow preferences only choose among eligible equivalent templates. The monitor rereads committed thresholds on its next evaluation. The planner reads preferences with its next ledger snapshot. Status reports unavailable routes and absent monitor support separately from drift.

## Linux CLI

Build `./cmd/capacity-policy` with the same toolchain as the writer. Use an owner-only working directory and umask 077. Supply flags before the command. Every command takes `-origin` with an HTTPS origin plus `-ca`, `-cert`, `-key` and `-token-file` paths to private files. No credentials are command-line values. Validation uses the authenticated writer so it can check actual dependencies. The console uses the same API at `/admin/api/v1/fleet-document`.

1. Use `export` to write normalized JSON to stdout or `status` to include the site, revision, drift and the latest 100 committed operation references.
2. Run `-file desired.json validate`, then `-file desired.json diff` for the full before and after documents. Use `-file desired.json dry-run` to save a private review file. Source JSON is bounded to 440 KiB. Unknown, repeated and case-folded fields are rejected.
3. Inspect the review. Run `-file reviewed.json apply` with that exact plan. The CLI repeats the preview and compares it with the reviewed result. The writer binds the canonical change to the caller, site, generation, revision and operation ID. Changed policy requires new review.
4. To roll back, run `-before OPERATION rollback` to generate a new plan for the configuration immediately preceding that operation. Review all intervening changes. Apply the new plan normally. No ledger state, charges or credentials are restored.

Dry runs execute validation and the proposed writes in an immediate transaction that always rolls back. Apply commits the document history, audit and management changes together after exact readback. A rejected change leaves no partial ledger edits. If a response is lost, inspect status for the original operation before attempting another change. Startup and subsequent reads use the committed journal. Out-of-band changes appear as drift and require a new comparison. Never reapply automatically after an uncertain outcome.

## Workload impact

Use **Validate and compare** or `capacity-policy diff` with the private
options above. The response contains `diff` and `impact`. The latter
has an input digest, ledger fingerprint, result digest, site revision,
observation and expiry times. Save a dry run for application. Send the
returned `diff.impact` pin with the review digest. The CLI compares the
entire impact as well as the canonical document. The writer recomputes
the comparison, then checks the ledger fingerprint and expiry under the
immediate transaction. A changed charge, authority, policy, eligibility,
feed or elapsed review window requires review again. Old unpinned reviews
must be regenerated. The maximum window is two minutes and earlier source
or model expiry wins. No preview creates a reservation. Normal admission
checks remain independent.

The recorded model replays up to 64 unique attempts, with a seven-day
arrival horizon. Job keys are truncated digests. Current workload rights
and exact host and pool routes constrain the history. Jobs without usable
times, mappings or observed releases cannot contribute invented durations.
Live queued and incomplete observations stay censored. Unknown, cancelled,
unserved, ineligible and omitted work stay separate. Each displayed row
contributes exactly once to each side. Lower bounds remain visible and
do not enter exact percentiles. Compare served counts on the same trace,
maximum wait misses and individual waits over the p95 target. The latter
is a tail count, not proof of a percentile breach. Cost uses unexpired
placement estimates in millionths and is withheld for an incomplete priced
set. Reverse view exchanges the two projections, preserving both sets of
displacements. To revert a committed document create a new rollback review.

This is a conservative queue model. Existing charges stay fixed even if a
recorded job has since finished. Only modelled arrivals retire in simulated
time. Runtime, setup and cleanup are held constant. A different profile
can change eligibility and fit. It does not predict faster execution.
Group and repository shares, starvation, service promotion, route preference
and host fit are evaluated on the frozen eligibility set. Sole-fit
preservation approximates loss by counting competing single-route jobs on
the destination host. There is no prediction of future inventory, external
runner acquisition, idle supply, preemption or team preference changes.
A broker revision may invalidate temporary caps. An unavailable feed
means unknown workload impact even if configuration validation succeeds.

### Detached scenarios

Use `-scenario` with `diff` only or enter a scenario in the document
editor. The optional `profile_by_pool` map assigns existing pool IDs to
desired catalogue names for simulation only. Omit jobs to retain recorded
arrivals. Supplying jobs replaces that entire trace and marks it synthetic.
Each entry needs a unique key, repository, workflow, profile, allowed
pool IDs in routes, arrival, setup and duration in seconds and a status of
ready, cancelled, censored, unknown or unserved. Use lower_bound for
observed minima. Only commissioned pool ownership is accepted. Synthetic
eligibility is an assumption, never permission. Clear the scenario and
review again for application.

For a synthetic trace take two repositories A and B with one equivalent
lane each on one host with a single free slot. Both arrive at second zero,
with zero setup and 60 seconds duration. A wins the initial tie. Add a
cancelled and a censored observation. With equal service priority and
group, raising B's repository priority moves B from 60 to zero seconds
and displaces A by 60. Raising A's cap alone leaves the host bottleneck
unchanged. Remapping A's only lane to an incompatible profile leaves
A ineligible and B served. The first two passes count two served, one
cancelled and one censored. The last counts one served, one ineligible,
one cancelled and one censored. Changing a real charge after review
invalidates the pin. None of these examples represents an installed run.

## Capacity recommendations

With policy documents enabled, open `#recommendations` as the independent
operator. The corresponding management route is
`/admin/api/v1/recommendations`. No decision on this surface changes a
policy or places an order. It groups competing changes into one ranking
per repository, with the slowest workflow as a starting point. Review
the eligible and omitted counts. The comparison uses the first 16
represented repositories and the same bounded arrival trace as document
review. Incomplete timing and approximate queue starts cannot establish
the observed p95. The worklist expires within a minute.

A repository needs three exact samples and misses on two UTC days against
its effective p95 objective (300 seconds without a rule), or at least
three observed smaller fits. Compare no change against a single runner
of additional quota, one weight unit, one placement tie-break and an
equivalent workflow preference. Smaller profile sensitivity uses measured
headroom and unchanged runtime. Preparation subtracts up to the measured
upper preparation time from setup for matching arrivals. These last two
need separate review. Neither sensitivity establishes operational savings.
The displayed range spans no improvement to model gain. Negative means a
regression. Costs require matched, current prices. Check displaced jobs,
neighbouring tails, protected work, coverage and missed maxima. A positive
tail gain alone cannot justify displacement of a neighbour.

Host alternatives reuse the investment comparison only for matching
ledger, policy, feed and planning inputs. Purchase advice additionally
requires representative observations, adequate independent days and
completions, current cost attribution and a stressed budget, outage and
slower-runtime comparison. Missing evidence withholds that decision.

POST actions use generation, evidence digest, key, latest prior operation
(or empty string), validity deadline and a fresh operation ID. Available
actions are assign (owner slug), snooze (24 hours), dismiss (reason),
revisit, review, track and outcome. The operator journal retains decisions.
Unchanged dismissals stay hidden across refresh and restart. A changed
revision or evidence produces a new review. **Open change review** performs
a validation-only transaction and returns the document and queue effects.
Export the draft for separate policy review. Record the baseline before
making any change, then record later eligible outcomes. A matching change
uses only subsequent arrivals. Check the reported confounders, intervening
changes and sample counts. The worklist cannot establish causality.

For example, two eligible lanes with a one-runner repository cap can
reduce model p95 from 120 to 60 seconds after a one-unit increase. A
one-slot host still produces 120 seconds and withholds the proposal.
If the feed expires before approval, the view withdraws the proposal and
the writer requires a new read. An observed baseline of 130 seconds on
20 arrivals followed by 85 on 12 later arrivals gives 45 seconds of
observed improvement against 60 predicted. The smaller sample is flagged
and the result remains observational.

## Repository scheduling shares

Operators with policy documents enabled can inspect **Repository shares** at
`#sharing`. Submit the optional `broker.sharing` section with a complete
reviewed replacement. Omit it on a complete replacement to disable future
lending. Existing charges and attribution survive withdrawal. Example values
below require matching commissioned repository IDs and pools.

```json
{
  "version": 1, "host": "example-a", "group": "builders",
  "duration_seconds": 900, "window_seconds": 3600,
  "repositories": {
    "10000000-0000-4000-8000-000000000001": {"normal": 2, "protected": 1, "lend": true, "max_burst": 0},
    "10000000-0000-4000-8000-000000000002": {"normal": 1, "protected": 0, "lend": true, "max_burst": 0},
    "10000000-0000-4000-8000-000000000003": {"normal": 1, "protected": 0, "lend": false, "max_burst": 2}
  }
}
```

Version 1 supports 2–16 repositories on one concurrent DIR host, one outer
group, identical subdivision membership, profile and resource shape. Normal
shares together must fit all physical, heavy, group and profile limits.
Each needs enough separate commissioned pools and hard ceiling for normal
plus burst. Protected slots are part of normal. Only unprotected idle
shares with a fresh positive queue check may be lent. Duration is 60–86400
seconds. The rolling window spans at least that duration and at most seven
days. Burst limits both simultaneous extra slots and loan starts within the
window. Both the original window and the current policy apply.

The writer charges grants, preparations and uncertain resources first. Only
a fresh matching job can initiate a loan. The same transaction records lane,
physical resources, attribution, policy revision and audit. Replay returns
the original receipt. After 30 minutes the oldest eligible demand takes
priority. Within the younger cohort protected demand has priority, with
returning lenders ordered by oldest outstanding loan within each tier.
Preference applies to future openings. No start time is guaranteed.

For a synthetic four-slot host with the example shares, the third repository
can run one normal job and borrow one slot each from the two idle lenders.
If the first lender returns after 20 minutes, the first loan has expired
but remains charged. A 1200-second loan of 2000 mCPU contributes 2,400,000
mCPU-seconds to each side. The lender gets preference at an eligible
opening. Exhausted disk still blocks that opening. An uncertain grant on
the second lender consumes its only share even with an empty queue. Reducing
burst or disabling sharing does not retire either loan. Only verified
physical retirement records a return. The operator view includes open loans
and the latest 256 returns, resource-time totals, observed queue ages,
refusals and independent one-opening projections with lending off. The
projection preserves retained charges and cannot authorize placement.
