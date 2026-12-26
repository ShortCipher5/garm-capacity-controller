# Following a blocked workflow across a shift

A single reviewer used an isolated browser with synthetic snapshots on the
operator-journeys branch over `43fd5b02`. The page mounted the console's
Triage, Daily, Commissioning, Lifecycle, Shift and draft comparison components
with the application stylesheet. It supplied local observations and an
unsaved numeric draft. No credentials, gateway, live writer, delivery or
policy submission were involved. The management view used the real comparison
component without the save form.

Times below include the reviewer's computer-use tool latency, reading and
navigation. Each row is one observation. These numbers are useful for
finding extra steps. They cannot predict human response time or support a
speed claim. See the [earlier static views](README.md) for visual context.

## From Overview to the blocker

The queue had jobs 31 and 36. The oldest reported wait was nine minutes.
The reviewer selected **Investigate oldest**, read the source, repository,
workflow 7, run 5, attempt 1 and job 31, then followed the responsible role's
link. The decision age was 50–53 seconds at selection. Workflow and ledger
read times were separate. The reviewer followed **Return to workflow review**
and **Return to filtered queue**. Both sizes retained Queued and restored
focus to the jobs area. The review was read-only throughout.

| Recorded reason | Next action | 1280 × 720 to action / return | 390 px wide to action / return |
| --- | --- | --- | --- |
| Host ineligible, zero groups | Repository operator checks membership in Commissioning | 3.8 s / 8.1 s | 3.8 s / 4.1 s |
| Host runner cap, two charged of two | Capacity operator reviews proposed limits without submitting | 4.4 s / 4.7 s | 3.7 s / 4.1 s |
| Occupied lane | Writer operator checks original retirement in Lifecycle | 3.7 s / 4.1 s | 4.2 s / 4.7 s |

The times run from the first activation to the role link and then to the
queue button. No dead ends on these six paths. The first design offered
only the oldest job and a floating return link. The revised console also
accepts a specific row and places return controls beside the evidence.
Selecting job 31 from its row, then inserting older job 42, returned focus
to **Investigate job 31**. Current routes use the recorded host as well as
the repository and pool. Without a unique decision the next step is a new
observation. No membership error is inferred.

## Handoff versus notes

The first reader selected A's acknowledged storage warning 1, critical
queue warning 2, job 31 and an outstanding owner decision. From opening the
handoff to exporting the private file took 10.3 s. A different local origin
opened a new snapshot 21 seconds later using the same synthetic alias. The
comparison took 8.8 s from opening the handoff through reading the local
file and displaying results.

| Original | Refreshed result |
| --- | --- |
| 1 | Recovery reported on the matching incident |
| 2 | Missing and unresolved. Only its scoped reference was available |
| 31 | Same attempt, now running, marked changed |
| Owner decision | Retained for independent confirmation |
| Outside selection | B's heartbeat incident 3, A's recurrence 4 and unselected queued job 36 were outside the earlier report |

The manual note recorded the two original incident numbers on A, job 31
attempt 1 queued and owner decision pending. Starting at the later incident
list and then opening Running took 4.2 s. This was the second pass, with
familiar data and notes already written. It required recognizing the absent
number and checking recurrence by hand. Both readings agreed on the known
outcomes. A shorthand note saying A recovered would be inaccurate. The file
made the gap explicit and distinguished new **or previously unselected** items.
Keep this comparison private and optional. The report confers no access,
approval or authority to release charges. A changed source during import
requires a new comparison.

## Incident grouping

Using the same three due notifications, opening the individual list and its
local notification preview took 4.0 s. Opening Shift and its 15-minute digest
took 4.2 s. A's storage warning and queue blockage appeared as two events in
one group with job 31, the host operator and separate next actions. B's
heartbeat failure remained separate, with no verified job link. The count
fell from three notices to two groups, one fewer repeated host summary,
zero missing events. Quiet hours subdued only warning 1. Both critical
events still required review even though the first warning had been
acknowledged. On the later read, 3 remained open and 4 explicitly referred
back to recovered 1. A replay of the digest with older job 42 still identified
31 as the oldest linked job. Job 42 had no matching decision.

Continue local review only. No evidence here warrants external delivery
under G06. Use the [restart history](../incident-replay/README.md) and
[producer limitations](../producers-983.md) before attributing storage
growth. A group association alone does not establish cause.

## Keyboard and high zoom

The 1280 × 720 browser used 200% page magnification through CSS zoom.
The browser's own zoom shortcut had no observable effect. The reviewer
also examined a separate 640 × 360 viewport for responsive reflow. The
accessibility tree exposed control names, focus, expanded state, the selected
phase, draft values and pressure text. No screen reader speech, switch device
or browser-specific zoom behavior was verified.

1. Tab twice from the beginning and press Enter on **Investigate oldest**.
   Focus moved to the review summary. A fixture key inserted job 42 above
   job 31 without changing the selection or focus. Tab and Enter opened
   the budget section.
2. Tab past the return link, increment the draft cap from 3 to 4 with Up,
   then Tab and Enter on **Compare draft with last loaded policy**. Tab
   focused **Draft differences**. Right kept focus in that scroll region.
   The table exposed saved 3 and proposed 4, with no submission.
3. Shift+Tab three times and press Enter on the return link. An initial
   return to the top of Triage cost three extra Tab presses. After correcting
   the target, a second keyboard pass focused the selected summary directly.
   Tab twice and Enter returned to the filtered queue in 7.5 s from selection.
4. From Job phase use Shift+Tab, Enter, Tab twice and Enter to read the
   incident history. The opening log showed 3, 2 and 1 with times and states.
   Tab through the queue to the job 31 control. A fixture key removed 31.
   Focus moved to Triage, which explained the removal and kept the outcome
   unresolved. The draft still showed 4. Dismiss returned focus to Triage.
5. Follow **Health checks**, Tab to **Read server metrics** and press Enter.
   CPU at 87% and root disk at 96% both had pressure text. RAM at 75% did
   not. Tab reached the named utilization region. Continue through the server
   and lifecycle links to **Storage and reserves** on A. Enter showed one held,
   2,000 of 4,000 mCPU charged, 2,048 of 8,192 MiB RAM and 4,096 of 20,480 MiB
   disk charged. Detected totals remained unknown.

No pointer-only interaction was encountered on these four review surfaces.
This is a scoped keyboard observation. It does not certify the whole console
or any installed change. Continue the per-job path and keep unfinished edits
separate. For browser reload use the [private draft and original receipt
procedure](../repository-review.md#interrupted-changes--1017).
