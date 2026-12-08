# Host pressure: read-only operator triage

The [stock observation dashboard](observer-dashboard.md) can show configured
whole-server headroom, reported Incus pool totals, and running guest counters.
Those are distinct measurements. A host with idle runners can still be under
operating-system pressure. Conversely, little reported available memory does
not establish that a CI job is stalled.

## What the pressure panel means

The observer starts with host-pressure collection and history disabled.
The optional installed route requires a separately commissioned signed
collector and exact host and assignment bindings. Use the configured
authenticated dashboard and review the current
[installed qualification handoff](tier3-observer-installed-qualification.md).

The current panel reports the enrolled source and its observation time in
UTC when evidence is within its approved window. An absent panel calls
for checking feature configuration and read authority.

| State | What it means | What to do |
| --- | --- | --- |
| Current | The last reading is inside its observation and review window. It is not a claim about present free runner capacity. | Check receipt time and compare with concurrent CI symptoms and raw headroom. |
| Stale | A previous receipt was observed, but its review or freshness window is no longer current. | Inspect the approved sampler and review path; do not count it as a live reading. |
| Unavailable | No usable current reading is available. Missing, denied, or failed data is not zero. | Check enrollment, authorization, source reachability, and scope without broadening permissions. |
| Off or absent | There is no pressure capability exposed by this observer view. | Use existing read-only diagnostics; do not infer health. |

Memory available is a host OS measurement, not a runner size estimate.
Full memory/I/O pressure describes time when all non-idle tasks were stalled
on the resource; it is not utilization. An observed zero full-pressure value
does not rule out partial stalls. History, where separately tested in a lab,
uses controller receipt time in UTC. Missing readings, reporting gaps, and
restarts are breaks, not invented measurements or continuity evidence.

## When CI slows down

1. Identify the exact host and job window; compare GARM queue and busy
   runner observations with host readings over that same window.
2. On the approved read-only surface, look for sustained pressure, swap use,
   and shrinking available memory. Check root filesystem usage separately
   from the Incus pool. Do not infer the responsible job from host counters.
3. If readings are missing or disagree, record the host, receipt time, job
   window, and uncertainty. Escalate recurring pressure through the
   existing operator process. Do not reboot, stop runners, disable pools,
   or change placement in response to this view alone.

## Pressure, preview, and placement authority

- **Host pressure and history are observations.** A fresh host reading has
  an exact receipt and a current review. A historical point describes
  its own time only. Host history cannot tell which workflow caused a
  stall or how much resource an individual job used. Per-job usage needs
  independently verified job-attempt and runner identity; do not attach
  host counters to a job by timing or hostname alone.
- **The stock preview is advice.** Check when it was calculated, which
  pool and host it describes, and whether that exact stock provider can
  actually use that host. No result, stale input, or a withheld preview
  is not a ready capacity decision. An advisory hold can exclude a host
  from a proposed plan; it is not a production pool pause. A pressure
  hold does not clear merely because one later reading is low.
- **Placement authority is separate.** A quiet host and a suggested
  maximum do not prove that another runner fits or that a mutation is
  authorized. GitHub queues work; stock GARM owns its runner lifecycle.
  Writing settings, enforcing a quota, or releasing a slot requires
  separately qualified authority and the applicable operator process.
  See the [stock scaling release boundary](stock-scaling-release-boundary.md).

## Escalation and recovery

Treat one idle snapshot or one pressure spike as weak evidence. In the
affected job window, inspect read-only memory availability, swap activity,
I/O stalls, and unreclaimable kernel slab where available. Correlate with
runner start/finish times and check whether the operating-system filesystem
or the Incus pool is under pressure. Large kernel allocations are not
automatically attributable to runner containers. Record sustained impact or
missing authoritative evidence and hand it to the operator; keep active jobs
running during diagnosis. Do not tune thresholds, clear holds, or reboot
automatically.

For recovery, look for fresh readings across consecutive observation
windows, declining pressure or swap activity, and the affected queue or
CI workloads progressing again. Reconfirm the same host/source and keep
a gap, a reboot, or changed enrollment explicit. If evidence is stale,
unavailable, contradictory, or the queued work is still stalled, leave
recovery unconfirmed. Any return to placement or change to a configured
limit is a separate operator decision, not a dashboard action.

## Lab acceptance boundaries

Use a disposable, explicitly authorized host and independently operated
enrollment and observer reviewers. Verify an authenticated current sample,
absent readings on failed review/sampler, stale-data withdrawal, no sampling
on passive dashboard reads, and cancellation leaving no current readings.
Keep the installed default off during qualification. Include negative checks
for mismatched pins and scopes and for unauthenticated dashboard access.
A synthetic fixture qualifies the exercised code boundaries only. It does not
establish real host or reviewer provenance, job-level usage, history durability,
automatic placement, or production readiness.
