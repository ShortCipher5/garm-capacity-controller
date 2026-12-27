# Queue decisions and draft comparison

Source based on fcc86fe7. These synthetic, hand-worked observations review
the decision and policy projections. No installed assignment or mutation
is implied. Use the [placement examples](placement-study.md) for longer
queues and counterexamples.

## One heavy original and a missing route (#953)

In **Scheduling and lifecycle archive**, select the job, inspect its latest
and preceding observations and follow **Inspect recorded ranks, charges
and competitors**. Keep attempts, group, server, profile and pool together.
A first-round ranking can differ from the final proposal. A proposal
cannot establish an actual runner assignment.

| Attempt and evaluation | Snapshot | Group and candidate | Recorded evidence and interpretation |
| --- | --- | --- | --- |
| Job H, attempt 1 at 10:00:05 | 10:00:00 to 10:01:00 | X / heavy / H0 / P0 | Two small originals occupy 2 cores and 2 slots on a 4-core, 2-slot host. H needs 4 cores and one slot. CPU binds first and slots also fail. |
| Same decision | Same | X / heavy / H1 / P1 | Eight available cores do not override workflow exclusion. No alternative here. |
| Same original at 10:02:05 | 10:02:00 to 10:03:00 | X / heavy / H0 / P0 | After verified original retirement H fits. A higher-priority repository has a proposal on H0. Check rank, aging and group pressure before attributing a delay. |
| Same original at 10:04:00 | Expired at 10:03:00 | X / heavy / H0 / P0 | Stale source. No spare capacity can be inferred. |
| Job U, attempt unknown | Workflow unavailable | No approved destination | Identity check required. Never infer routing from free memory. |

The optional lane archive records successful planning evaluations, including
refusals. It cannot recover pre-planner failures. Stale or incomplete
records imported for historical review remain unconfirmed. A missing
workflow no longer removes a known job from the projection. Existing
readers of older records cannot establish an absent validity deadline.

## Frozen policy changes (#952)

Use **Preview queue order and capacity** after matching capacity, overview
and broker revisions. Freeze inputs. The local model uses the original
fixed route for each request and retains physical and inventory holds.
Recheck the source revision before opening review. A separate explicit
save checks again. An intervening revision switches to field comparison.
Server-side revision checks remain authoritative.

Two hosts each have three identical slots. The six-slot fleet limit and
all resource ratios agree. Outer X on H0 and Y on H1 each already hold
one slot. Repository and group ceilings allow three each. Pool caps and
stock eligibility allow the following requests. Equal priority, no aging,
and older X1 before Y1 yield this trace.

| Request | Existing group charge | Saved weights 1 / 1 | Draft weights 1 / 2 |
| --- | --- | --- | --- |
| X1 on H0 | 1 | Rank 1, 16.7% | Rank 2, 16.7% |
| Y1 on H1 | 1 | Rank 2, 16.7% | Rank 1, 8.3% |
| X2 on H0, needs three slots | 1 | Waiting, host ceiling | Waiting, host ceiling |

Group share is the largest resource fraction divided by its effective
weight. Two-to-one is a preference, never a job-count promise. Both
originals remain charged. Replaying the same frozen inputs starts with
new local counters each time. Changed memberships need fresh route
evidence. Match recorded attempts independently before using examples.

## Two independent editors (#975)

Tabs A and B load revision 20 with group ceiling 6 and weight 1. A lowers
the ceiling to 4 and removes pool P. B proposes ceiling 5, weight 2 and
an idle change on P. After A commits revision 21, B's revision check
presents these values.

| Field | Original | Current | B draft | Disposition |
| --- | --- | --- | --- | --- |
| Group ceiling | 6 | 4 | 5 | Leave unchecked to preserve 4 |
| Weight | 1 | 1 | 2 | Select this independent change |
| Pool P idle | 0 | Absent | 1 | Cannot apply to a removed pool |

Reapply the selected edit to a copy of revision 21. The new draft retains
4, changes weight to 2 and excludes P. Load current capacity and repeat
the frozen comparison. A rejection never retries a write. Keep any
uncertain outcome blocked until the original operation is resolved.
