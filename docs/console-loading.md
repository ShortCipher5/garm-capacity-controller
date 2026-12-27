# Console loading and refresh

The fleet console loads setup, policy planning, job analysis, reconciliation and history when a panel approaches the viewport or the operator opens a direct link. Mounted editors retain their local state during navigation. If a module is unavailable use **Retry**. Keep each release's complete asset directory available for clients still using its index. A reload ends the session and discards unsaved local drafts. The job-only listener still exposes only its permitted views.

The production build at 485e9449 delivered 1,431.65 kB of initial JavaScript (401.38 kB gzip). With split panels the entry and initial module preload total 640.51 kB (189.36 kB gzip), a 55% reduction in initial uncompressed bytes. These Vite sizes exclude CSS and later panel downloads. The entry remains above Vite's 500 kB chunk warning.

The client holds one private overview in memory for each authenticated session. An unchanged response reuses the validated body with the server's new read time. Each conditional GET still rechecks read authority and current ledger eligibility. Original host timestamps, observation deadlines and job leases continue to age independently. The conditional response saves network payload, with a complete server-side snapshot read on each request.

Identical simultaneous history reads share a transport until the last subscriber leaves. Overview polling pauses while hidden or offline and resumes on return when enabled. A changed server identity, backward overview clock or failed authorization invalidates the session. Reconnect explicitly. Disconnect clears credentials, in-flight requests and the cached body. A server without these response headers returns full responses. Reverting the console and service requires no data migration.
