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

## Startup budget and measurements after 28690bcc

Run `npm run build -- --manifest` in web, then `node --experimental-vm-modules measure.mjs`. The latter walks static imports once per entry and reports incremental dynamic routes relative to the entry. It also parses and compiles unexecuted ESM using Node 24.18 and its V8 code cache. VM times include module construction and cache decoding. They are a proxy for parse cost. They exclude execution, rendering and network time.

|JavaScript path|Before bytes / gzip|After bytes / gzip|
|---|---:|---:|
|Entry|649072 / 189870|382836 / 107927|
|Required preload|7930 / 2737|7930 / 2737|
|Total startup|657002 / 192607|390766 / 110664|
|Fleet overview increment after successful read|0 / 0|176066 / 56455|
|Jobs increment from startup|96372 / 26788|119339 / 36418|
|Server editor increment from startup|356345 / 92966|543637 / 154202|
|Team route increment from startup|20534 / 7719|22496 / 8869|

These are per-file Node gzip sizes, excluding styles and headers. Initial compile fell from 25.75 to 12.61 ms in one capture. Code-cache construction rose from 21.16 to 23.38 ms. Startup plus the first fleet view costs 566832 bytes, 167119 compressed. The 500000-byte target applies to initial sign-in including required imports. Later routes share modules, so do not add the incremental columns together. In particular, servers share the fleet view. Combined cold delivery to servers fell from 1013347 to 934403 bytes while its incremental chunk graph grew. Jobs-only connections skip fleet rendering. Team and management routes request their own modules from the hash and require independent access before reading privileged content.

### Manual local comparison

Use separate fresh loopback origins for each production build in the desktop in-app browser. Serve immutable hashed JavaScript with gzip and a ten-minute cache, HTML and the synthetic read response uncached. Supply only the overview from a detached synthetic fixture with no hosts, no jobs, 200 pools, disabled provisioning and no active credentials. Record navigation start to first token field, submit to first daily job selector, and captured change to the Running jobs heading using a DOM mutation observer and the monotonic clock. Select Running with the keyboard, then reload and reconnect with a new session. These single observations measure DOM readiness, with no claim about paint or installed latency.

|Session|Sign-in ms before / after|Overview ms before / after|Queue switch ms before / after|
|---|---:|---:|---:|
|Cold|119 / 98|67 / 38|4 / 5|
|Reload with warm assets|723 / 111|38 / 30|2 / 1|

The old reload is an outlier. No repeat distribution was measured. The cold switch regressed by 1 ms. On a slow 1 Mbit/s connection the 81943-byte initial gzip saving represents about 656 ms of transfer. A fleet reader then needs about 452 ms plus a module round trip. The extra request may outweigh the saving at high latency. Reconnecting in the same release can reuse modules, while the read session and validated data must be established again.

Jobs, pools and host cards use keyboard-accessible pages of 40. Totals and placement calculations still use the full snapshot. Refresh keeps the page within range. A missing dashboard module clears the read session and offers reconnection. Panel retry retains other mounted drafts. Top-level route failure offers a reload with a draft-loss warning. Publish all hashed assets before the index, keep the old immutable assets through the longest supported open session and rollback window, and retire only after old clients have reconnected. Never cache authenticated responses in shared storage.
