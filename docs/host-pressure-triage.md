# Host pressure: read-only operator triage

The [stock observation dashboard](observer-dashboard.md) can show configured
whole-server headroom, reported Incus pool totals, and running guest counters.
Those are distinct measurements. A host with idle runners can still be under
operating-system pressure. Conversely, little reported available memory does
not establish that a CI job is stalled.

## What the pressure panel means

The installed observer CLI does not enable the host-pressure collector or
history. The lab adapters use separately authenticated host reviews and an
exact fixed-command sampler. A missing panel is not a health check: the
capability can be off, the source can be unconfigured, or the authenticated
view can be unavailable. Do not use a different credential or exposed route
to make the panel appear.

When exercising the current-only panel in an approved lab:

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
