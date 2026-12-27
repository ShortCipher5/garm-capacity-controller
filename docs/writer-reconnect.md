# Cancelling a job during runner preparation

A missing queue entry did not free the slot. Even an authenticated cancellation
left job 91 charged until the writer received the original retirement evidence.
Job 92 then took the slot once. This is the isolated interruption review for
#994 and #950 on [035f49fd](https://github.com/ShortCipher5/garm-capacity-controller/commit/035f49fd4cd9fe69abc3e6e5318dfdb3f2a33d21).

## How to read the evidence

The [paired readings](writer-reconnect.csv) contain selected fields from the
actual Overview responses. Each interruption has a **before** and a
**fresh_writer** snapshot. Multiple rows at one point mean multiple receipts.
Blank means the field was absent. Identifiers are shortened to 12 characters
for comparison only. Never use a prefix to authorize an operation. Distinct
isolated ledgers reuse deterministic fixture IDs.

I used a temporary interactive adapter in a Linux container with external
networking disabled. I reused the [host and queue setup](../internal/tier1writer/unattended_fixture_linux_test.go),
[provisioner configuration and dropped replies](../internal/tier1writer/unattended_turnover_linux_test.go)
and [synthetic owner](../internal/tier1writer/guarded_dir_turnover_linux_test.go).
The adapter exposed individual actions, including withholding the owner's
response immediately after the START claim and supplying an active job
followed by a cancelled conclusion through the synthetic history source.
The writer, allocator, SQLite, provisioner and web component came from the
same revision. No automated suite or CI ran.

1. Observe the queue with `DemandClient.Observe`. Compare each host's
   `LaneStatus`, allocation count and original with `ReadDirLaneReservations`
   and the global charge in `ReadBrokerGrantState`. Keep the external
   fixtures stable during each interruption.
2. Read the authenticated Overview. Close the writer listener and database.
   Start a fresh process with `tier1writer.NewServer` against that same
   activated database, identity and enrolled pins. Read reservations,
   totals and Overview again before enabling any effects. Close this writer.
3. Restore the full service with its stock routes and reconnect both
   provisioners to their original journals. Poll the waiting host or
   retry the indicated operation. The extra **reconnected** and **replay**
   rows capture these actions. Render the captured responses through
   [FleetSummary](../web/src/operator-overview.jsx) with React server rendering.
   Compare **Recent allocation receipts** with **Waiting for placement**.
   A recorded refusal is historical. Read the queue separately.

These were clean writer restarts. The external fixtures remained in the
controlling process. No power loss, browser transport failure, installed
host restart or live GitHub event was exercised. The [first birth and
integration review](original-runner-review.md#first-birth-and-the-pilot-record)
covers overlap with #981 and #982. This exercise used already admitted
synthetic hosts. It grants no standing admission.

## One shared slot

The expectation was one charge per original across restart, no second
assignment on retry and no reuse from withdrawal alone. Job 91 belongs to
repository 30, workflow 40. Job 92 belongs to repository 31, workflow 41.
Both profiles cost 1,000 mCPU, 1,024 MiB RAM, 4,096 MiB disk and one slot.
Each reserved or consumed row below held exactly that total. A zero means
all four totals were zero. Each snapshot pair showed the same stated
writer state and operator instruction.

| Interruption | Queue and host journal after reconnect | Ledger and Overview before → after opening a fresh writer |
| --- | --- | --- |
| Withdraw 91 before reservation | 92 queued. No A allocation. B ready on first poll. | Zero → zero, no receipts. B then reserved once. |
| Drop committed reserve reply before staging | 92 waiting. A held with `lane_reserve_refused`, zero allocations. Retry staged one original, zero starts. | Reserved → reserved. Provisioner checks the original operation and attachment. |
| Drop committed attach reply | 92 waiting. A held with `lane_attach_refused`, one allocation before and after retry. Zero starts. | Reserved → reserved. Same provisioner guidance. Check the journal to distinguish the two holds. |
| Attached, before grant | 91 queued. A ready, one allocation. | Reserved → reserved. No assignment shown. |
| Grant committed | 91 queued. A ready, zero starts. | Consumed → consumed. Allocator checks grant and stock CREATE. |
| Withhold commission on launch | 92 waiting. A ready, one allocation, zero owner CREATE calls. | Consumed → consumed. Grant linked, no confirmed launch. |
| Withdraw after START claim, before START record | 92 waiting. A ready. One owner CREATE call, no observed original. Replay required original readback. | Consumed → consumed. Stock request charged. Provider checks CREATE and START. |

Before assignment, the synthetic cancellation removed 91 from the queue
and left 92 queued. This is negative evidence only. The later exact
cancelled completion supplies a positive event for a known runner.
The withdrawal, dropped replies and interrupted START used separate ledgers.
The ready, grant and withheld commission observations shared a ledger.
For every refusal of 92, B reported `capacity_in_flight` and zero allocations.
Overview recorded `group_runners`. Replaying a committed reservation can
finish staging the original even after withdrawal. It supplied no job
assignment. The owner counter increments on entry to CREATE, so an interrupted
START claim cannot establish that a runner started or that it is absent.
Those unresolved originals stayed charged.

## Lost CREATE reply through first reuse

This sequence used one ledger and one pair of journals throughout. After the
START record, the owner lost the reply and the queue changed from 91 to 92.
Request `b16119fb4a3f`, operation `f5aff3e62de9`, allocation `67e4999f3c51`,
stock request `3e1ca8f2bb5c` and original `b4f8b6eea4bc` stayed linked.
A retained one allocation and one recorded start. B remained unallocated
until the final poll.

| Interruption | Ledger and journal | Overview before → after opening a fresh writer |
| --- | --- | --- |
| CREATE reply lost | 91 consumed. 92 refused. Duplicate CREATE required readback and never re-entered the owner. | Runner start recorded → same. Observer must check assignment. |
| Recover the exact handle | 91 consumed, A ready. 92 queued. | Start → start, still no assignment. |
| Read active assignment | One assignment for runner 123, run 191, attempt 2. 92 refused. | Assignment observed → same. Observer checks the terminal event. |
| Read exact cancelled completion | 91 consumed. 92 refused. | Cancellation observed → same. Custodian checks deletion and storage retirement. |
| Retire without storage proof | One retirement write, `blocked_dir_original_retirement_evidence`, 91 consumed. 92 refused. | Cancellation observed → same. No release displayed. |
| Supply proof | 91 released. Zero charge, A journal still ready. Repeating deletion after restart returned the same release with one retirement write total. | Matching receipt → same. Provisioner checks seal and refreshes queue. |
| Poll A | Zero charge. The epoch-one seal read through `SealedAllocationDigest` for epoch two matched `67e4999f3c51`. A had no further demand. | Receipt → same. Prior wait for 92 still visible. |
| Poll B | 92 still queued, one B allocation, journal ready, one reserved slot. No start claimed for 92. | 91 released and 92 reserved → both retained. Prior wait cleared. |

Release `b03905d3d7ff` and receipt digest `72dadbfdddf6` persisted through
the duplicate deletion, seal and B reservation. The new B operation was
`b550b6eae41e` on request `129875685db3`. A separate manual walkthrough also
delivered the cancelled completion as the first assignment evidence.
It identified the same attempt and kept the charge until proof arrived.

## Independently funded sibling

In a separate two-slot ledger, job 93 used a larger profile on B. The
expectation was that a missing storage receipt for A would neither hide B
nor prevent B using its own capacity. The queue contained 93 and both
journals were ready. Each row below spans a fresh writer process.

| Event | Receipts shown before and after | Global mCPU / RAM MiB / disk MiB / slots |
| --- | --- | --- |
| Withhold A storage proof | 91 cancelled and consumed, 93 reserved | 4,000 / 5,120 / 12,288 / 2 |
| Grant B | 91 still consumed, 93 grant linked | 4,000 / 5,120 / 12,288 / 2 |
| Confirm A retirement | 91 matching release, 93 grant still linked | 3,000 / 4,096 / 8,192 / 1 |

The ledger and display agreed throughout this walkthrough. The sibling progressed to
grant, with no claim of a running job. Installed turnover and mixed-size
qualification remain separate under #948 and #951.
