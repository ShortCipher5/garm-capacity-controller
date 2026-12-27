# Fleet integration and outstanding decisions

The initial source review spans `1fb86b1e` through `cdcf3f47`. The changes were reviewed against the issue descriptions and discussion. Linux command builds and a web bundle build provide compilation evidence. Automated tests and CI were deliberately skipped. Prior results below belong to the linked revisions. Nothing in this review changes an installed candidate, dispatches a job, communicates an alert, or authorizes rollout.

## What an operator can conclude

**Hold the installed trial.** The [last pilot checkpoint](https://github.com/ShortCipher5/garm-capacity-controller/issues/907#issuecomment-8101892892) and [expired identity discovery](https://github.com/ShortCipher5/garm-capacity-controller/issues/1033) precede any new authenticated run. The two role stacks were reported stopped and the replacement material staged. There is no verified deployment of these merges. Keep the original ledger, all obligations and independent fences intact. The stock GARM preview is read-only. Existing registered idle runners can still accept work during a pause.

The final #982 head `09fd555b` includes the #1029 dashboard change `d1fec642`. The [original comparison](original-runner-review.md) separates that packaging work from first birth. The #981 integration is already in the baseline. The [12–24 month fleet strategy](fleet-strategy-983.md) links each module to its approved direction and review evidence. No change to stock GARM is required.

| Question | Evidence and next action |
| --- | --- |
| Can the first runner start on an empty host? | The [local writer comparison](https://github.com/ShortCipher5/garm-capacity-controller/blob/8c446b40f86cfc12df06327ac38d2457152e48dc/docs/turnover-983.md) reports A1 then B1 through seal. No live assignment follows from the fixture. A fixed preallocation bypasses first birth. |
| Can A2 run after B1? | Under prospective-only policy the first missing transition is the epoch-two reservation. With independently supplied full admission the local fixture reports all three releases. Follow the [successor handoff](successor-handoff.md) for a separate deployment review. The original setup, restart and retirement never confer standing admission. |
| Can another job use a cancelled job's slot? | Only after positive reconciliation. The [cancellation matrix](original-runner-review.md#queue-withdrawal-and-uncertain-results) describes seven interruptions. The [current scheduler history](turnover/README.md) ends with one charged and four waiting when the fifth retirement is withheld. It models host effects. The [paired readings](writer-reconnect.md) show job 92 waiting through cancellation and taking the slot after confirmed retirement. |
| Is it safe to overlap sizes or prewarm? | Keep the installed ceiling unchanged and preparation at zero. [Preparation costs](preparation-cost.md) demonstrate displaced work. A single-slot comparison cannot qualify independently commissioned overlap. |
| Can a restored site resume? | Keep the [restored copy disabled](disabled-recovery.md). A post-snapshot delta, missing custody or uncertain writer authority blocks recovery. Preserve the canonical writer and require independent reconciliation. |

## Merged source and worked examples

| Merge | Scope | Review |
| --- | --- | --- |
| a3ce5792 | #1033 | [Dormant, never-used two-host renewal and expiry warning](dormant-dir-renewal.md) |
| 6dc157f1, 59c5f72a, cdcf3f47 | #940 #948 #950 #985 #993 #994 #996 | [Original operation](original-runner-review.md), [setup completion](successor-handoff.md), [synthetic turnover](turnover/README.md) |
| ffcc47a2, db0e3747 | #949 #976 #1022 | [Readiness history](pilot-readiness-review.md) and [rollout boundaries](rollout-review.md) |
| 926644f3, de3a2c8f | #977 #990 #1021 #1023 #1024 | [Disabled restore](disabled-recovery.md) and [site loss](site-loss.md) |
| 2e93cfd0, f0e6ca55, 6d0d4808 | #955 #979 #1025–1027 | [Observed arrivals](demand-coverage.md), [runner cost](runner-cost.md) and [standby cost](preparation-cost.md) |
| 8349c0ad, fcc86fe7, e39d35a7 | #941 #947 #952–954 #975 #978 #984 #992 #997–1000 #1028 | [Placement](placement-study.md), [investment comparison](investment-study.md) and [policy review](policy-decision-review.md) |
| 35cf821d | #1031 | [Host CPU qualification](../deploy/runner-cpu/QUALIFY.md) |
| 4a5bb2a5, 938de9bd | #944 #945 #964–971 #988 #989 #1009–1017 | [Repository scope](repository-review.md), [assignment history](assignment-review.md) and [server review](server-review/README.md) |
| 6291e8cf | #946 #972–974 #991 #1008 #1018–1020 | [Desktop and narrow views, selection and shift comparison](console-review/README.md) |
| e69c2269, 03c736cb | #942 #943 #956–963 #986 #987 #1001–1007 | [Producers](producers-983.md), [observed workloads](workload-review.md) and [timestamped incident replay](incident-replay/README.md) |

Follow-up work in `43fd5b02` adds [private draft generation and host commissioning renewal](dormant-dir-renewal.md#authorize-and-commit) to #1033. Both hosts require independent approval before writer recovery. The [queue study for #941 and #954](queue-study/README.md) in `4b1d04fc` covers priority aging, sibling limits, fragmentation and policy readback across a SQLite restart.

Renewal plans from `ef82a7ce` onward bind both issuer keys and each service key. Repeat planning with the independently enrolled fence verifier before publishing an approval. Its record must contain a valid Ed25519 public key in lowercase hex. Hold any earlier plan with a different approved digest and preserve the original fence.

The [timed operator review](console-review/interactive.md) in `47e46d30` covers #987, #991, #1008 and #1018–1020. It uses isolated components, including 200% CSS page magnification, and records the limits of accessibility and timing observations.

The [repository interruption review](repository-review.md#browser-interruption-review) in `4078258b` covers four changed or retained repositories. The [runner readback](original-runner-review.md#operator-readback-of-interrupted-work) in `f0ecf413` separates observed cancellation, an uncertain charge and matched physical retirement. The latter uses synthetic console inputs. It does not establish the writer's behavior across a new restart.

## Open work by responsible role

The [seven installed rows](roadmap-938.md#seven-installed-checks-from-907) remain under [#948](https://github.com/ShortCipher5/garm-capacity-controller/issues/948). Preserve the earlier failed evidence there. Record exact deployed revision, site reference, time and independent reviewer for each row. Use only redacted references outside approved private storage.

| Issues | Owner and remaining evidence |
| --- | --- |
| #904 #1033 | Site custodians need independent identity and signing custody, approved source and image provenance, repository and workflow scopes, immutable native slot mappings and current observations. Qualify expiry, replacement, refusal, interrupted renewal, negative cases and paired restart before using the narrow renewal path. Other ledger shapes remain held. |
| #940 #948 #985 | Writer, workflow and UI reviewers need installed A1/B1/A2 with original queue, attempt, runner, host, release and next placement. The [isolated review for #950 and #994](writer-reconnect.md) covers interrupted handoffs, sibling visibility, duplicate suppression, withheld proof and first reuse. |
| #951 #995 | After cap-one evidence, capacity operators can compare serial and simultaneous independent slots. Use the same arrivals for cold, unregistered preparation and separately eligible registered idle. Capture the missing mixed-size and host-loss series below. |
| #948 #53 | The [#1031 offline study](rolling-cpu-study.md) covers rolling admission and ledger restart. Host custodians still need independent disposable kernel, cgroup, isolation, restart and throughput evidence before any runtime enforcement claim. |
| #945 #964 | The [four-repository browser review](repository-review.md#browser-interruption-review) covers reload and changed access. The requested automated cases remain deferred. Discovery and restoration of a draft carry no approval. |
| #990 #1023 | An independent second operator must perform the disabled recovery rehearsal and record timings, discrepancies and unresolved steps. |
| #892 | The storage authority must approve an exact supported ZFS identity source. On separately authorized isolated hardware, record custody, durable first write, monotonic generations, replay and conflict behavior, real capped creation, reconnect, drain, deletion, physical absence, next admission and rollback. Keep the backend disabled. Never import a pool to discover identity. |
| #268 | Analytics owners must first authorize the deferred advanced analytics and authenticated JUnit evidence scope. Retain the measured workload reports separately. |
| #53 | Release owners must approve a pinned build, migration, consistent backup, disabled recovery, fencing, stock continuity, reviewers, monitoring and stop conditions, then record explicit rollout and rollback decisions. Engineering merges confer no operational authorization. |
| #938 #939 #983 | Keep G01–G26 as the approved direction, in tier order 1, 3, 2. Record any future decision from G27 in #939. No new site selection, automatic profile changes, external delivery or purchase. Retain the parent trackers until their remaining reviews are complete. |

## Mixed-size measurements still missing

The previous [mixed retirement example](https://github.com/ShortCipher5/garm-capacity-controller/blob/8c446b40f86cfc12df06327ac38d2457152e48dc/docs/turnover-983.md#cancellation-and-interruption--994995) reports a retained heavy charge of 3,000 mCPU, 4,096 MiB RAM and 8,192 MiB disk. A separately funded small job proceeded. It withheld a terminal observation while the writer remained reachable. There is no corresponding installed failover result.

| Series | Current evidence | Decision pending #948 |
| --- | --- | --- |
| Small, cold and prepared | Busy example saves 75 s and displaces 54 s. Quiet example saves zero and displaces 88 s. These are assumptions. | Keep zero until actual hits, wait saved, resource residency and drain meet approved limits. |
| Medium and heavy | No matched cold and prepared observations on commissioned slots | Keep zero for both. Measure full CPU, RAM, disk and slot charges even during idle preparation. |
| Eligible registered stock idle | No comparable series | Keep separate. Measure registration, assignment, drain and retirement with stock eligibility evidence. |
| Simultaneous and host loss | No matched reference and loss timelines | Repeat with one limiting dimension at a time. Retain a sibling across restart and record refusal of the oversized third job. Compare the surviving host against the same no-loss demand. Count blocked and completed jobs and time until positive reconciliation of each original on return. |

Capture queue to ready, wait, contention, idle resource seconds, drain and outstanding charges per profile in each series. An absent sample remains unknown. Recovery time starts with the loss of observations and ends only when original identities and all resource totals reconcile. Keep installed timings and synthetic clocks separate.
