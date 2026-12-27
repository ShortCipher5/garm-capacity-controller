# Decisions under competing demand

Source based on 6d0d4808, including reviewed replay logic from 8c446b40.
Open **Readiness and continuity → Compare placement decisions**. The
scenarios use the same model as **Scheduling and lifecycle archive →
Replay recorded routes**. Units are seconds, mCPU, MiB and slots. S, M
and H are respectively 1, 2 and 4 cores with 2 GiB RAM and 4 GiB disk per
core, one slot each. The following results come from the synthetic model.

Archive mode requires a stable budget and explicit eligible candidates at
the selected revision. No route is inferred from free space. The model
starts empty. A first sighting is an optional lower bound. Unknown durations,
unrecorded competitors and existing charges outside the selected trace
prevent a conclusive forecast. Check [the arrival denominator](demand-coverage.md)
before interpreting results. All examples retain the existing planner.

## Preferred work and displacement (#998)

Three S jobs A0, B0 and C0 occupy H0 from zero through seconds 300, 300
and 10 respectively. A1 and B1 arrive at 1 and 2, each needing 30 seconds.
D1 has no eligible route and remains unserved. At 10 the three-slot ceiling
allows one start. A and B each hold one slot. Equal weights put A1 first.
B weight two makes its occupied share 0.5 versus A's 1, so B1 takes
the slot. A0 and B0 keep their original commitments in both runs.

| Seconds | Equal | Prefer B |
| --- | ---: | ---: |
| A1 wait | 9 | 39 |
| B1 wait | 38 | 8 |
| Burst, maximum A wait | 360 | 380 |
| Burst, maximum B wait | 377 | 257 |

The burst adds 24 alternating A and B jobs every three seconds starting at
4. Both serve 29 jobs in 480 seconds and leave D1 unserved. Inspect the
specific competing placement in each row. An indirect change without a
witness is left unattributed. Return acceptable tail waits to G04 and G13.

## Unequal hosts (#997)

H0 has 4 cores, 8 GiB RAM, 16 GiB disk and three slots. H1 has half those
resources and two slots. Only H0 can take H. S can use either. M is
restricted to H1. S arrives just before H in the same scheduling decision.

| Workload | First compatible | Preserve sole fit |
| --- | --- | --- |
| S and H for 100 s, one M at 1 for 40 s | 3 in 200 s, H waits 100 s, M waits 0 | 3 in 140 s, H waits 0, M waits 99 s |
| H for 20 s, four M at 1 for 20 s each | 6 in 120 s, 2 by 60 s, worst M wait 60 s | 6 in 180 s, 1 by 60 s, worst M wait 159 s |

Headroom is integrated separately for every resource over each run's own
elapsed time. The smaller host cannot fit M beside S. Preserving H0 is
worth comparing where H is the actual constraint. Keep the ordinary rule
when delaying work on H1 costs more.

## Overlapping membership and aging (#1000)

B-X and B-Y occupy both physical slots on one server at 0, one job per
group. A-X and C-Y arrive at 1. B-Y2 arrives at 2. Each group looks only
half used under a two-slot ceiling while B consumes the entire physical
budget. B-Y completes at 90 even if its membership is removed at 30.
B-Y2 loses its only route and cannot use B's higher weight to regain it.
The other four jobs finish. With membership retained and group limits
reduced to one, A and C exchange worst waits of 89 and 119 seconds.
Review combined repository occupancy before changing group limits.

At H0 release times 1799, 1800 and 1801 the waiting H starts at 1819,
1800 and 1801 respectively. In the first case high-priority S jobs fit
first. The next H opportunity comes only after they leave. Aged work
never raises physical ceilings. The [combined queue study](queue-study/README.md) separately compares
planner decisions across a disposable SQLite restart for #954.

## Repeated bounded windows (#999)

Replay the same first minute of each release cycle independently with
ordinary weights and a proposed H0 hold for B, expiring at 60. C is an
unscheduled urgent job. The explicitly cancelled request never runs.

| Cycle | B wait before → after | C wait before → after | Unused hold seconds |
| --- | --- | --- | ---: |
| On time | 70 → 0 | 0 → 55 | 40 |
| Missed, next release at 150 | 0 → 0 | 0 → 55 | 60 |
| Shifted to 130 after expiry | 0 → 0 | 0 → 55 | 60 |
| On time with H1 withdrawn | 80 → 0 | 75 → 55 | 40 |
| Missed with H1 withdrawn | 0 → 0 | 75 → 55 | 60 |

The maintenance proposal delays A by 70 seconds. No case preempts a
running job. Keep ordinary weights. The apparent gain for B disappears
after a shift and missed releases waste the full hold. Review any future
proposal against several actual peak windows with complete coverage.
