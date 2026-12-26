# Cap-one turnover history

The Linux `capacity-sim` command uses the current job planner with two fictional repositories and two hosts. Run it without a service or ledger. These CSV histories were generated in a network-disabled container using 03c736cb plus the simulator change. The [previous writer and lane evidence](../original-runner-review.md) covers the separate A1/B1/A2 handoff and the journal interruption cases. Full admission was present in the successful three-job fixture. Prospective rollout alone stops before A2. No installation or production qualification follows from this model.

```sh
capacity-sim --turnover-bursts 10 --turnover-seed 996
capacity-sim --turnover-bursts 10 --turnover-seed 996 --retirement-limit 4
```

Each burst supplies ten simultaneous jobs alternating between A and B. The first pool alternates by burst. The seed selects two repeated deliveries. The tenth distinct job withdraws before reservation. A uses host s for five virtual seconds, B uses l for ten. The fifth assignment cancels after one second. Weights are 1 and 2 respectively. Host l is initially unavailable in each burst. Both pools share one slot. No spare is requested. The simulator reopens a private model snapshot after a lost reservation reply, during cancellation and between retirement and replacement. The broker receives the outstanding charge and remaining group budget at each event. Proposals are advisory, including when a job has just arrived. Assignments, interruptions, host effects and positive retirement evidence are modeled. The simulator does not open a production journal or contact a writer.

## Prefix review for #996

I grouped the [530 event rows](bursts.csv) by event, ledger balances and original job to compare them with these hand calculations. No divergent prefix appeared. Each group below carries the expected balances throughout.

| Rows | Events | Reserved minus released | Started minus completed minus cancelled | Observed new proposals |
| ---: | --- | ---: | ---: | --- |
| 130 | Arrivals, duplicates and withdrawals | 0 | 0 | One except the five first B-only observations |
| 100 | Reservations and lost-reply resumptions | 1 | 0 | Zero |
| 90 | Assignments | 1 | 1 | Zero |
| 100 | Completions, cancellations and pending-proof resumptions | 1 | 0 | Zero |
| 100 | Retirements and resumptions after retirement | 0 | 0 | One except ten empty queues |
| 10 | Hourly quiet reads | 0 | 0 | Zero |

Queue size equals distinct arrivals less withdrawals and reservations in all rows. Each original had one of three outcomes, with repeated observations ignored. Ten withdrew without a start, 80 completed with a single matching assignment and retirement, and ten cancelled with one matching assignment and subsequent retirement. Peak charge was one. At the end of burst N, releases equal 9N, completions 8N and both cancellation counts N. Every empty hour ended with zero charges. The next burst started from new demand.

| Pool | Starts | Virtual waits in seconds and counts | Median | P95 | Maximum |
| --- | ---: | --- | ---: | ---: | ---: |
| A | 45 | 0, 5, 10 and 15 each ten times, 20 five times | 10 | 20 | 20 |
| B | 45 | 20 five times, 21, 31, 41 and 51 each ten times | 31 | 51 | 51 |

The [short history](held.csv) withholds the fifth retirement. Job 0008 cancels at second 21. The model reopens with five reservations, four releases, four waiting jobs, one charge on s and zero proposals. The full history differs at that point because it supplies retirement for 0008 and permits B's job 0001. Continue the single-slot review. Physical endurance, process recovery of the installed writer and actual queue timing remain unknown.
