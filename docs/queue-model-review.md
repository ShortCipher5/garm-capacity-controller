# Compare queue projections offline

From this revision on Linux with CGO and the pinned modules available, replay only the synthetic fixtures.

```sh
go test -count=1 -v ./internal/adminview -run '^Test(Queue(Comparison|Differential|Population)|IndependentRunSampling|DelayedStartAcrossReload)$'
```

Record the checkout commit with the queue-v1 table. The tests use detached Go values and a disposable forecast file. No admission store or service is opened. The comparison evaluates both input orders. Each order uses 15 cohorts with at most 30 fitting runs, two queued jobs per projection and four evaluation attempts per row. Each cohort has a baseline, a deliberately biased alternative and one refit per deleted observation. Treat these as bounded input costs. Record elapsed time and peak memory separately on the review machine.

## Reading the table

Fitting starts at Unix second 1700000000. Setup, execution and retirement normally take 1, 60 and 1 seconds. One observation extends just the named phase by 120 seconds. Two jobs arrive together on one lane. The next day's held-out trace contains three observed second-job waits of 63, 63 and 183 seconds and one cancellation. One of the 63-second starts arrives after the 24-hour censoring threshold and after the slower job. The input permutation reverses fitting samples, prediction order and the initial start batch, preserving delivery boundaries.

Compare the before row to each omission and to the biased row. Width and signed delta are seconds. Divide covered by completed for empirical coverage. Late means beyond the high bound. Corrected is included in completed. Withheld cases have no retained predictions, so width zero and missing median mean unsupported. The deliberately biased interval moves both endpoints ten minutes later and must lose all coverage. The table records the observed queue-v1 results on the combined review checkout with forecast revision `24c3dc60e5132b45ccb4a6cc3d42466d7213234e`. All five focused tests passed with Go 1.26.11 on Linux. Reversing the inputs produced the same table. The biased intervals covered zero of three completed starts in each supported cohort. Each supported baseline included one corrected observation and one remaining censored attempt. In the execution cohorts with 11 and 30 runs, one start exceeded the upper bound.

The precompiled test process took 45 ms wall time and reached 25,728 KiB peak resident memory across the five tests. This single local measurement excludes compilation and does not predict installed performance.

| Independent runs | Before width for slow setup / execution / retirement (s) | Width after deleting slow run (s) | Before coverage for execution | Median midpoint error for execution (s) |
| --- | --- | --- | --- | --- |
| 2 | withheld | withheld | unavailable | unavailable |
| 3 | 240 / 120 / 120 | withheld | 3/3 | 60 |
| 10 | 240 / 120 / 120 | 0 | 3/3 | 60 |
| 11 | 0 / 0 / 0 | 0 | 2/3 | 0 |
| 30 | 0 / 0 / 0 | 0 | 2/3 | 0 |

At eleven observations removing an ordinary run can widen the interval again. Flag a cohort for review when a single deletion removes support, changes observed coverage or shifts width by at least a minute. Keep genuine slow runs. This recommendation leaves scheduling and confidence thresholds unchanged.

## Comparing assumptions

The differential replay compares lane, first blocking dimension, start and release relative to simultaneous arrivals in fixture order. Its first mismatch identifies only a synthetic ordinal and synthetic projection values. It exercises an unrelated busy lane, a burst above the normal share with an idle lender, a heavy limit and an unknown original. Both projections keep the existing charge. No loan is created. The forecast ranks by policy and can project measured running completions or preparations. Investment replay uses arrival order, may consider alternative routes and holds current charges throughout. Compare identical routes, ordering and durations before treating a divergence as a defect.

Plans show a shared population for all base and stress scenarios. Each in-window recorded row, including one without a known start, is either modeled or assigned exactly one aggregate omission reason. Repeated identities are all withheld. A modeled first sighting counts as a lower bound and blocks ranking. Queued work is counted separately. Missing observations on the busiest lane can improve the apparent tail while leaving the monthly price unchanged. Restore timing evidence before making a purchasing comparison.
