# Fleet operations review

The installed baseline belongs to CJ. No management change or local check requires a new pilot revision. Keep [#948](https://github.com/ShortCipher5/garm-capacity-controller/issues/948) for installed evidence and [#939](https://github.com/ShortCipher5/garm-capacity-controller/issues/939) for decisions. See the [operator handbook](operator-handbook.md), [earlier console review](fleet-operations-938.md) and [commissioning handoff](commissioning-handoff.md).

This review covers the merged #980, main through cee2c4c6 and the follow-up branch. “Local” means an engineering path exists for the stated case. It does not assert installed acceptance. “Partial” identifies a narrower implementation or missing evidence producer. “Site” requires independent installed work. Existing repository tests cited here are evidence locations, not a claim that every suite was rerun.

## Per-issue checklist

| Issue | Status | Connected behavior and boundary |
| --- | --- | --- |
| #948 | Site | The seven rows below carry #907 forward. No new authenticated A/B/A evidence. |
| #949 | Local | Continuity compares independent setup failures, distinguishes first use and retains missing rows against a captured baseline. Release, workflow authority and custody require independent checks. |
| #950 | Local + site | Recent original requests, held siblings, wait decisions and release receipts remain visible. Lost-reply and turnover fixtures in internal/tier1writer cover replay. A bounded feed cannot prove every successor or physical absence. |
| #951 | Site | Separate mixed-slot charges, held capacity and preparation counts. Physical pressure, restart contention, registration behavior and cold versus prepared latency require the installed trial. |
| #952 | Local | Freeze policy-matched capacity, queue and charges. Compare ranked starts, shares, holds and caps. One latest recorded route per unambiguous waiting job. No all-route allocator prediction. |
| #953 | Partial | Exact repository, workflow and job matching, original refusal details and current route checks. A missing decision has no proven reason. Full losing-candidate rankings and historical eligibility are not in the writer feed. |
| #954 | Local | Broker regression around 1,799 / 1,800 / 1,801 seconds under small-job arrivals and an oversized request. Existing sibling and restart checks remain separate. |
| #955 | Partial | Hourly execution starts, wait and authorization P95 by host and profile revision, spare resource hours, break-even and per-repository displacement replay. No authoritative prepared-hit or counterfactual routing history. |
| #956 | Partial | Separate attempt groups, distinct run counts, profile revisions and exact-job operator annotations. Automatic verified workflow revision, logical job and matrix-leg capture is absent from ordinary assignments. |
| #957 | Partial | Queue, placement to create, create to start, bootstrap claim to receipt, start to recorded assignment, execution, recorded completion to release, stop to release and placement to release. Machine boot and actual GitHub registration timestamps remain missing. |
| #958 | Partial | Reviewed cohorts require independent runs, adequate CPU and sampled memory and disk. Hold out the last independent run. This tests peak fit, not empirical runtime under another size. |
| #959 | Partial | Filter repository and compare covered CPU, assignment CPU, RAM and disk, individual peaks and coverage. Historical group identity and an all-jobs usage denominator remain unavailable. |
| #960 | Local | Runner bytes and inodes are distinct from Linux root storage. A short projection needs current, decreasing samples without a large gap. No cleanup action. |
| #961 | Local | Opt-in writer evaluator runs without a browser. A private journal persists through restart. The separate CLI monitor remains usable for standalone installations. |
| #962 | Local | Per-scope opening, last observation, acknowledgement, mute expiry, handoff, verified recovery and linked recurrence. Grouping is by scope, not claimed causality. External notification delivery stays off. |
| #963 | Partial | Four comparable UTC weeks, overlap seconds, weekly peak, wait, profile, held-out error and unknown windows. No automatic outage or synthetic-run provenance on the historical feed. |
| #964 | Local | Save a seven-day private-browser checklist, resume against current catalog and recheck before linking. This assumes an operator-private browser profile. No account roaming. |
| #965 | Local | Selection provenance, retained assignment disposition and current membership review before saving. A selection never constitutes registration. |
| #966 | Local + site | App selection, stock handoff, identity readback, group, route and workflow checks. Actual eligibility and first assignment need writer observations. |
| #967 | Partial | Save affected routes, restore against current membership and compare charges, idle and held evidence and recent release IDs per server. An absent route cannot attest native cleanup. |
| #968 | Local + site | Encrypted target and journey resume after reading current profiles. Discard reviews and repeat inspection before any change. Exact installed preflight, setup and monitoring remain separately authorized. |
| #969 | Local | Detected totals, reserve and mixed size previews, independent host and group ceilings. Missing inventory cannot qualify a host. |
| #970 | Local | Withdraw multiple hosts in the impact view. Compare linked demand, other budget fits, idle registrations and retained originals. Verify alternatives with the writer. |
| #971 | Local | Compare three UTC starts and local offsets. Model a second overlapping withdrawal and export with stop conditions. Slots after exclusion are a reviewed input. |
| #972 | Partial | Site-scoped pool fingerprints allow deliberate transfer without tokens or policy changes. Destination obtains its own snapshot. No automatic cross-origin return to a scroll offset or cryptographically verified site pairing. |
| #973 | Local | Daily overview shows queue, active jobs, longest wait, server measurements, repository fits, holds, incidents and recorded decisions. Explicit independent reads and expiry apply. |
| #974 | Local | Named route views cover current groups and mapped pools. Personal history views recheck hashed workflow, repository, server, profile and date selections. No historical scaling-group filter without membership evidence. |
| #975 | Local | Compare current, original and draft fields. Selectively reapply supported edits after validation. Membership changes need separate review. No automatic mutation retry. |
| #976 | Local + site | Keep backend, site, topology, release and reviewer history in an opt-in encrypted board. No candidate inherits approval. |
| #977 | Local + site | Compare disabled inventory fingerprints and charges. Missing writer or recent operation remains unresolved. Independent custody, consistency and fencing are separate. |
| #978 | Local | Replay eligible extra slots, resized supply, priority, a spare, unchanged and faster-workflow scenarios. Compare median, P95 and worst wait per repository. Inputs are assumptions, with fixed runtimes for resizing. |
| #979 | Partial | Reconcile host cost to cents by observed repository, workflow and outcome. Compare CPU bases, enter reviewed non-execution hours and export. Automatic historical prepared and held residency remains unavailable. |

## Seven installed checks from #907

Keep the earlier [failed checkpoint](https://github.com/ShortCipher5/garm-capacity-controller/issues/907#issuecomment-7692820284) and [runtime evidence](https://github.com/ShortCipher5/garm-capacity-controller/issues/907#issuecomment-7691361702) attached to the record. Check for newer evidence before repeating any case. Each entry needs the actual candidate, site, evidence time and independent reviewer.

| Owner and evidence | What still needs confirmation |
| --- | --- |
| CJ and host custodian · #904 | Clean install and upgrade, separate roles, credentials, challenge freshness, observers, baseline stock CI, checkpoints and mismatched readiness rejection. |
| CJ and UI reviewer · #919 | Two hosts, two authorized repositories, active writer limits, group, sizes, priorities, revocation, stale reviews, lost replies and restart readback. |
| CJ and workflow owners · #948 | Under an approved cap of one, link A1, B and A2 to queue, original runner, host, retirement proof and successor. No manual replacements. Keep the separate fixed trial and first birth evidence distinct. |
| Host and writer operators · #951 | Concurrent different sizes, independent slots, blocked third demand, held sibling after restart and physical CPU, memory and storage floors. |
| Capacity operator · #951 and #955 | Compare cold and prepared zero/one with separately eligible stock idle. Verify no early registration, continuous charging and withdrawal. |
| UI and observer reviewers · #268 | Correlate admission, pressure and runner usage with original job identity. Exercise expiry, rotation, unsupported measurements, retention and sizing. |
| Independent recovery reviewer · #53 | Pause and completely drain, detach, verify native cleanup, back up consistently, assess the disabled restore and rehearse rollback. No production activation by implication. |

Follow the [guarded DIR runbook](../deploy/guarded-dir/OPERATOR_RUNBOOK.md). ZFS remains separate under #892. No incident, cost estimate or site record authorizes an installed operation.
