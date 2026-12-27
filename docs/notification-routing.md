# Incident routing and review

Configure `fleet_dashboard.incidents.routing` in the private writer
configuration. Omission keeps every incident local. Review changes through
the normal configuration process. On the first evaluation the journal
records the previous and new policy digests, rule count and effective time
in a separate 64-change audit. Keep the approved configuration for each
digest. A decision alone grants no delivery permission.

```json
{
  "owners": {"Fleet":"operations"},
  "rules": [
    {"scope":"Fleet","owner":"operations","zone":"UTC",
     "days":[1,2,3,4,5],"quiet_minutes":[1320,480],
     "critical_override":true,"digest_minutes":5,"ack_minutes":10,
     "tiers":["primary","secondary"]}
  ]
}
```

First matching rule wins. Optional scope, kind (exact incident rule),
severity and owner match literally. Owner defaults to operators.
Use a named time zone, weekdays 0 (Sunday) through 6, and a half-open
quiet interval in local minutes, optionally spanning midnight. Empty
days allow all days. Quiet and excluded days yield to explicit critical
override only. Maintenance, operator mute, missing evidence and synthetic
workload evidence still suppress. Deadlines and digest intervals use
elapsed time from opening and last issue respectively. Each missed
deadline selects the next tier, capped at the final tier. On a forward
clock jump only the currently due decision is emitted. A backward step
before the last journal timestamp blocks publication. Monitor cadence
bounds resolution. No inference of recovery is made on a gap.

Use Incidents in the operator console for the latest 256 records and 256
routing changes. Assign preserves acknowledgement. Handoff requires a new
acknowledgement and keeps the original opening time. Mute alone expires in
1–1440 minutes. Acknowledgement suppresses escalation until handoff or
recurrence. An older acknowledgement with no timestamp remains effective
without inventing a lag measurement. Every action needs a management
identity, matching generation, current journal revision and non-secret note.
A changed route invalidates the previous delivery key in the same journal
commit. A digest summarises one recurring incident generation. A fresh
opening after recovery receives a new ID and key.

## Offline comparison

Run `capacity-notification-preview` with a single JSON document on stdin.
It has no sender. Supply `source` as `recorded` for reviewed, redacted
observations or `synthetic` for a scenario, the candidate `policy` above
and an array of `cases`. Each case covers a single generation, with all
its observations in order. Keep acknowledgements and mutes on subsequent
observations while effective. Use empty events for a known missed case.
Omit expected for unlabelled evidence. Input is bounded to 4 MiB, 1024
cases and 4096 observations. Example with an intentionally local policy

```json
{"source":"synthetic","policy":{},"cases":[
 {"expected":true,"impact_at":"2026-03-02T22:08:00Z","events":[
  {"id":1,"scope":"Fleet","kind":"Storage","severity":"critical",
   "opened":"2026-03-02T22:00:00Z","at":"2026-03-02T22:00:00Z"}
 ]}
]}
```

For the policy above, a synthetic Monday in UTC gives the following
expected decisions. All cases have scope Fleet. A and B open at 22:00.

| Case | Observation | Decision |
| --- | --- | --- |
| A, negative | 22:00 warning | Off schedule, next review 22:01 |
| B, positive | 22:00 critical, impact 22:08 | Critical override to primary |
| B | 22:01 same signal | Duplicate, same key |
| B | 22:02 unknown | Missing evidence, cancel pending, retain open |
| B | 22:03 fresh critical | Override to primary |
| B | 22:09:59 acknowledgement | Cancel pending one second before escalation |
| B | 22:10 acknowledgement retained | Acknowledged, no secondary dispatch |
| C, positive | No observations | Missed |
| D, negative | 12:00 warning | Primary, false positive |

This example yields 1/2 missed positives, 1/2 false positives among
negatives, 1/8 duplicate observations, 7/8 known readings and 4/4 labelled
cases. Lead time is 480 seconds across one matched impact. Acknowledgement
lag is 599 seconds across one first acknowledgement. Divide sums by the
respective sample counts. Zero denominators are unknown. Compare the same
labelled window and scopes before signing off a policy digest. A key
measures a routing decision only. It cannot prove delivery.
