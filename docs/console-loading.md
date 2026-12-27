# Console loading and refresh

The fleet console loads setup, policy planning, job analysis, reconciliation and history when a panel approaches the viewport or the operator opens a direct link. Mounted editors retain their local state during navigation. If a module is unavailable use **Retry**. Keep each release's complete asset directory available for clients still using its index. A reload ends the session and discards unsaved local drafts. The job-only listener still exposes only its permitted views.

The production build at 485e9449 delivered 1,431.65 kB of initial JavaScript (401.38 kB gzip). With split panels the entry and initial module preload total 640.51 kB (189.36 kB gzip), a 55% reduction in initial uncompressed bytes. These Vite sizes exclude CSS and later panel downloads. The entry remains above Vite's 500 kB chunk warning.

The client holds one private overview in memory for each authenticated session. An unchanged response reuses the validated body with the server's new read time. Each conditional GET still rechecks read authority and current ledger eligibility. Original host timestamps, observation deadlines and job leases continue to age independently. The conditional response saves network payload, with a complete server-side snapshot read on each request.

Identical simultaneous history reads share a transport until the last subscriber leaves. Overview polling pauses while hidden or offline and resumes on return when enabled. A changed server identity, backward overview clock or failed authorization invalidates the session. Reconnect explicitly. Disconnect clears credentials, in-flight requests and the cached body. A server without these response headers returns full responses. Reverting the console and service requires no data migration.

## Search from an active session

Open **Search** or press Control K or Command K away from an editor.
Type up to 128 UTF-8 bytes, choose a type, or enter a prefix such as
`job:42`, `policy:7` or `command:readiness`. Exact identifiers rank first,
followed by identifier prefixes, substrings and text in the displayed
detail. IDs stay strings. Use the arrow keys and Enter to inspect, Escape
to close. Search has no mutation command. Details include exact identity
and selected facts. Review links open the owning surface in place.

Fleet reads use the authenticated search report. Delegates use the separate
certificate-bound team search POST. Object creation for matching is scoped
before ranking or counting. The server budget is two seconds per query.
The client waits 180 ms after typing and cancels obsolete requests. A page
contains up to 20 results from at most 25,000 matches. The reviewed policy
window is 500. Current and recorded jobs are bounded by timing feed coverage.
Delegated job visibility is limited to 128 waiting jobs in the approved
repository. A missing or restricted source differs from a complete empty
page. Independent reads must agree on the site, generation, policy and
authorized result digest to continue or open an item. No index is persisted
in the browser. Closing, hiding or disconnecting drops results. Expiry is
at most 15 seconds and may be earlier for a feed or grant.

* Two matches for job 42 show the source, repository, workflow, run and
  attempt separately. Select the matching attempt and open its timeline.
  Team members can inspect the scoped waiting explanation.
* Revoking a leaf invalidates subsequent queries and selection. A denied
  response clears results. A result already delivered cannot be recalled.
* With a policy draft open, use the touch button to inspect a host by
  label. Escape returns focus to the initiating control. In-page review
  navigation preserves mounted editors. Unsaved edits remain local.
