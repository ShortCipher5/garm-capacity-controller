# Provisioning incidents across monitor restart

For #1005, the offline simulator accepts a JSON array of synthetic polls and writes one JSON report per line. It uses the writer's incident evaluator, acknowledgement and file journal in a new private temporary directory. It never opens a capacity ledger or contacts a service. Journal loss cannot release or modify an allocation. The separate writer monitor reads a snapshot and has no admission action in its evaluation loop.

```sh
capacity-sim --incident-replay < docs/incident-replay/polls.json
```

Use monotonically timed polls with a UTC timestamp and an events array, or set failed to true for a failed read. Use synthetic positive operation numbers and ordered audit sequence numbers. Outcomes are accepted, unknown, failed or succeeded. Reuse a sequence to replay a receipt. An empty event array indicates lost coverage. Restart opens a new monitor instance from the saved file before the poll. Acknowledge specifies an open incident number after that read. The replay is limited to 512 polls and 1 MiB of input. Discard partial output on error. The journal is disposable. Never supply an operational export.

## Recorded review

Linux build on 59c5f72a plus this change, in a network-disabled container with a temporary filesystem. The [polls](polls.json) use a virtual one-minute cadence and two interruptions on 15 December 2026. I compared the [returned history](history.ndjson) with the expected states by hand. The two restarts reconstruct all monitor state from disk in the same process. This measures journal continuity only.

| UTC | Expectation | Report |
| --- | --- | --- |
| 09:00 | Two failures produce one warning | 1 opened |
| 09:01 | Replay 2 and accept operation 13. Acknowledge without recovering | 1 active, acknowledgement saved, revision 3 |
| 09:02 | Failed read makes the condition unknown | 1 unknown, 2 evaluation failure, journal unavailable to operators |
| 09:22 | Reopen, replay 1–3. Collector works again. Missing terminal crosses 15 minutes | 2 recovered, 1 acknowledged and active, 3 collection gap, 4 missing terminal |
| 09:23 | Timely poll, still no terminal | 3 recovered, 1 and 4 active |
| 09:40 | Empty audit after interruption and expiry of the 30-minute window | 1 unknown, 4 active, 5 audit gap, 6 recurrence of 3 |
| 09:41 | Timely poll with a newer sequence carrying a success dated before acceptance | 6 recovered, 1 unknown, 4 and 5 active |
| 09:42 | Fresh success for the pending operation | 1, 4 and 5 recovered together |
| 09:43 | Reopen and repeat success | Same six recovered incidents, 12 transitions, revision 10 |

Six expected recoveries, six observed. Zero false recoveries, missed openings or duplicate openings on this history. The new guard rejects a terminal timestamp earlier than the outstanding receipt. A new sequence alone is insufficient. Retain local incident reporting. Missing operations during a gap may never appear in the input. This trace cannot establish coverage of an unavailable source or delivery by an external service.
