# Maintenance rehearsal

Use `python3 scripts/disruption_review.py < scripts/disruption.json` on synthetic data only.
This complements [maintenance](maintenance.md). No grants or release receipts are issued.
Compare revision 1 as both snapshots against revision 2 with a job starting after pause.
The second preview should go stale even though the host list is unchanged.
Keep stable runner IDs across snapshots. Only a complete retirement record can remove a missing registration.
Use a list of immutable original charge IDs for each snapshot. The report
retains their union, including any original that disappeared before another
charge arrived. A registration retirement cannot discharge a physical
obligation. The retirement list is independent fixture evidence and is
considered only on a complete, strictly newer inventory. The same runner
identity on two hosts makes the fixture ambiguous and stops the review.

Supply one move per independent physical lane. A replacement host offers one lane unless the fixture declares additional independent `lanes`. The planner minimizes the number of hosts used, charging every move against its lane and host budget. Use Python 3.10 or newer.
Free resources and the shared budget must already exclude all retained charges.
The exact search is limited to twelve candidates and moves. A missing assignment
means no simultaneous fit. Groups count overlapping requests once per host.
Windows use half-open minute offsets against the same recurring arrival trace.
Unmeasured arrivals still count toward heavy exposure. The lower bound assumes
parallel noninterruptible jobs and excludes cleanup. The separate rolling return
scenario requires four positive checks at every step. No rehearsal authorizes
return or clears the installed fleet pause. Execution and timing are deferred.
