# Archived release rehearsal

Start in a clean checkout with only Python and the archived synthetic manifest.
Run `python3 scripts/release_review.py < scripts/release_archive.json` twice
from separate copies and compare the JSON decisions. The input contains
fictional revision tags and counters. Never supply site configuration.
Calls are keyed by gateway then writer. Each sender declares one schema
and the peer lists its readable schemas. Empty reasons mean the declared
pair matches. No call is sent. An unchanged check carries no approval.

Revision 2 changes only the gateway package. Compare against the previous
manifest as both inputs to isolate the affected checks. Then advance only
the writer response and observe the older reader hold. A present fallback
must support the retained schema and previous gateway. Neither compatibility
nor a matching manifest proves that restoring or running it is safe.
Compare `reader_holds` independently of message compatibility. In revision 2
both writers declare schema 32 while the retained database uses 33. Adding
33 to the candidate's readable schemas clears only its database hold.

Timeline order uses operation-local sequence across restarts. Times and
uncertainty radii share one unit. An incomplete chain stays unresolved.
Preserve the positive integer operation number when shuffling archived rows.
Confirmation requires gateway acceptance, writer recording and gateway
confirmation in sequence, each with a process number. Missing clock evidence
leaves timing uncertain even when the sequence establishes the outcome.
Retention uses records per turnover and bytes per record. Previously pinned
bytes are outside the compactable population. Actual SQLite overhead and
installed timing remain unmeasured. Preserve #53, #904 and #948 holds.
See [integration review](integration-review.md).
