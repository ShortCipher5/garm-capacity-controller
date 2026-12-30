# Standby economics on detached traces

Use Python 3.10 or newer with IANA time zone data. The replay accepts synthetic input only and writes an advisory JSON report to standard output.

```sh
python3 scripts/standby_review.py < scripts/standby.json
```

At d10bb61 the [hourly study](preparation-cost.md) compares one protected original to cold starts. It leaves overlapping or open evidence incomplete. The standby-v1 fixture preserves that uncertainty in the paid interval total and adds two reserve policies to the same cold baseline. Neither this replay nor the historical study changes settings or the [zero workflow-bound stock minimum](stock-idle-eligibility.md).

## Reconcile the charge first

Use one ID per synthetic obligation. All times and counts below are whole minutes. The half-open residency begins at charge and ends only at an explicit verified release. The historical cutoff limits measurement and every unresolved original reduces every scenario's slot count throughout. Phase overlaps are attributed once, in descending order of busy, cleanup, startup and idle. Missing phase ends supply no duration. Uncovered time is unknown. Mark a closed, successfully reassigned busy interval as `reuse`. Repeated or overlapping reuse evidence contributes only the earliest age. A still-live original without verified reuse is right censored at cutoff. An age exactly at a proposed limit is outside that limit.

| Obligation | Startup | Idle | Busy | Cleanup | Unknown | Total | Reuse evidence |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 5 | 5 | 7 | 3 | 0 | 20 | First reuse at age 10 |
| 2 | 2 | 0 | 0 | 0 | 8 | 10 | Still live at age 10 |

These are hand expectations. In particular, a limit of 15 has one observed hit and one censored observation before the limit. Do not turn that into a 50% success rate.

## Replay the same held-out demand

Use homogeneous, independently commissioned synthetic slots, one original per slot. Up to eight traces of 2,880 minutes and 128 arrivals each fit a 64 KiB input. The calendar uses separate local weekday and weekend minute ranges on UTC instants. Missing local minutes are skipped and the second occurrence in a repeated hour receives no additional preparation window. No calendar is fit on the evaluation trace.

The cold policy has no preparation. The global policy requests one unregistered spare shared across eligible teams. The protected alternative requests one per listed team in order. Every minute the replay handles projected cleanup, then queued arrivals in input order, then preparation requests only if no work is waiting. A rejected candidate is one unsuccessful preparation request in a minute. Each hit avoids the lead time and still pays boot time. Unused preparations incur cleanup when the modeled calendar closes or TTL elapses. These projected returns affect synthetic slots only. Still-open preparations are reported separately. The P95 is nearest rank over modeled starts, including those scheduled beyond the last arrival window. Missing starts remain waiting and suppress net queue savings. The idle exposure measures ready-to-transfer minutes in the evaluation window and their CPU, RAM and disk products.

In the weekday release spike the first A and B jobs can both consume protected preparations. Only one can hit the global reserve. Cold service pays five minutes before execution. The quiet spring trace has 60 scheduled minutes and no possible reuse. The fall trace has 120 scheduled minutes despite three elapsed hours in the corresponding wall-clock interval. Compare each team's tail delay, unused returns and rejected candidates with total idle exposure. No projected service enters observed history.

Idle prices are low and high cost per idle minute. Boot values are bounded savings per successful reuse in the same units. Required hits round idle cost divided by savings up to an integer, tested against the optimistic ceiling of one hit per arrival. Unknown costs withhold the conclusion. A possible break-even can still fail due to eligibility, timing or displacement. No installed timing, DST environment or test execution has been verified here.

The replay partitions available slot minutes into free, preparing, prepared,
starting, busy and cleanup. Unresolved historical charges are excluded from
available slots throughout. Registration is modeled only during execution,
with immediate assignment and deregistration at completion. Eligible
registered idle minutes are therefore zero. Prepared minutes represent
unregistered transfer candidates. These assumptions cannot establish actual
registration or physical retirement.
