# Local diagnostic review

From certificate access, sign in as fleet operator and open Diagnostics. The writer requires the independent management bearer and pinned operator certificate for GET and POST on `/admin/api/v1/diagnostics`. The fleet read token and delegated certificates cannot create packages. Keep private recovery points, logs and handoff notes separate.

Choose a request digest from Timeline, an exact host ID, an incident number or a fleet window. Set a time range of at most 24 hours. Preview returns the role, selection type, interval, collection and expiry times, policy revision, checksum, exact file size, check, event and worker counts and omissions. No file exists yet. Only the four latest redacted previews are held in memory. The single-use review expires within 25 seconds and sooner for short evidence leases. Reopen a preview after a stale selection.

Export checks identity, authority, generation, preview and the exact audit head. A short writer transaction records operation, actor, manifest digest, selection type and size before returning bytes. The audit documents approved export even if the browser loses its response. The writer creates no partial file. The browser creates a local download only after receiving the complete response. No automatic delivery occurs. Inspect timing and resource totals for possible indirect identification before sharing.

### Read offline

Preserve the original canonical JSON bytes. Build the standalone reader from `./cmd/capacity-diagnostics`. Run `capacity-diagnostics < fleet-diagnostic.json` on the review machine. It bounds input to 256 KiB, verifies exact schema, event order, enumerations and both SHA-256 checksums, then prints a formatted copy. Compare the manifest digest to the independent handoff or audit entry. Checksums alone do not authenticate provenance.

The [synthetic example](diagnostic-synthetic.json) follows operation alias 1 on host alias 1 through reservation, placement, assignment, completion, process retirement and release. The missing job reader prevents conclusions about the rest of the queue. Aliases are local to the file. Never join them across bundles. Time is UTC milliseconds since the Unix epoch. Context rows show temporal proximity only. Accounting reflects current scoped charges at collection. Never infer historical headroom, physical absence or authority to release.

| Condition | Result |
| --- | --- |
| Role, generation or audit head changes | Reject export. Refresh with current authority. A failed final check can still leave the audit receipt. |
| Missing reader | reader_missing with the bounded readiness reason. |
| Large history | At most 1024 recent audit rows scanned by host or window, 128 events included and 512 checks. history_not_retained, event_limit or check_limit warns about omissions. Oversized final bundles are refused. |
| Unrecognised field or incident payload | Unknown request or wire fields fail validation. Free text and source payloads have no output field. Unknown event types are dropped with unsupported_kind. |
| No exact host match for an incident | no_host_link. No scoped accounting available. Do not interpret zeros as evidence of absence. |
| Conflicting operation links | context_only. Investigate the private original on the writer. |
| Missing source events or window mismatch | no_events or outside_window. No reconstruction or fabricated evidence. |
