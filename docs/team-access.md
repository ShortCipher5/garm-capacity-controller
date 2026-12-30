# Scoped team access

The original single-owner deployment keeps its independent dashboard read bearer and operator certificate plus management bearer. They remain fleet-wide. Keep both private. Delegated users need neither bearer. Do not distribute them to team members.

To opt in on the fleet dashboard, set `team_access` to true with the existing management listener and write token configured. The listener verifies client certificates against its configured client roots. No delegated grant exists on first use. Use the operator certificate and management token at `/#team`. Verify each individual certificate fingerprint out of band. Review the entire proposed grant list, its scopes and expiry times before confirming. Access requires the same active writer generation. A writer handoff requires fresh review.

| Role | Explicit access |
| --- | --- |
| Fleet administrator | Enrolled operator only. Review, replace or revoke grants, read requests and use separate management controls. |
| Server operator | One commissioned server. Read pooled charges, inspect scoped activity and request maintenance. |
| Repository administrator | One GARM repository UUID. Read usage, request a cap, prefer or clear a commissioned workflow route. |
| Developer | Read one repository's usage and scoped activity. |
| Auditor | Read one named server or repository, including history and export. |

Each delegated client leaf may appear once. Use a dedicated short-lived client identity distinct from writer, owner and stock credentials. The maximum grant lifetime is 366 days. Unknown, expired, ambiguous and stale grants fail closed. Reads authorize before returning the result. Each refresh and export fetches a new scoped projection. A previously downloaded report is an independent copy. Protect it accordingly.

## Limits and review

GET `/admin/api/v1/team` returns the commissioned pools for the principal, their current attributed charges and totals, active preferences and up to 100 recent scoped events. Unattributed charges remain on the fleet ledger. Team reports exclude them. Team client certificates cannot use fleet-wide API routes. No team operation activates a pool, alters capacity, changes a workflow allowlist, releases a charge or authorizes infrastructure operations.

POST the exact change from the same origin for review, then include the returned review digest to commit. The digest covers the site, caller, writer generation, broker revision, team revision, operation ID and document. The writer rechecks role and scope in the same immediate transaction as the audit entry. Inspect history by operation ID after an uncertain response. Each new policy starts a new delegation period. The operator retains access to prior journal records. Capacity and maintenance requests remain proposals for separate management action.

Preferred routes affect only an eligible, equally ranked direct DIR match of the same size and profile. A missing route cannot introduce eligibility. A new grant list resets all team preferences. To revoke, remove the grant and confirm the complete replacement. An empty list revokes all delegates. To return to single-owner mode, revoke all delegates first, then disable team access. Disabling hides the endpoint and stops using team preferences. Stored history remains available upon re-enabling.

## Request inbox

Open **Team access → Read current access**. The inbox is part of the same
authenticated GET. Repository administrators can request a temporary
increase to a positive repository limit. Server operators can propose one
maintenance window. The window must fit within 30 days and the grant.
Supply a justification. An old proposal needs a revision with dates before
approval. An owner can revise or withdraw a pending request. A fleet
operator can ask for information or reject with a requester-visible reason.
Omit other tenant identities and sensitive details from that reason.

POST a `request` in place of `policy` or `action`. Use a fresh operation
per transition. For `submit` include `start_unix`, `until_unix`, `reason`
and the desired `runners` for capacity. Subsequent actions include `id` and
the latest history `sequence`. `revise` replaces the proposal. Use the same
review and confirmation round trip described above. A 409 requires fresh
readback. After a lost response retry the identical reviewed command only.
An operation ID identifies a single mutation. The original request ID
continues across revisions.

The operator sees current charged runners, uncharged global slots, affected
pools, workflows and service targets. Eligible lane counts compare one
independent placement per lane with the same charges. Potential displacement
counts queued jobs competing on the affected hosts, or queued work losing
a route during maintenance. Wait ranges summarize available current
estimates. Missing observations mean unknown impact. No projection releases
a slot. Only the requester sees their own case under their current delegation.
The operator can also see prior decisions.

Use `approve` then a **separate** `apply`, each with a newly confirmed
`evidence_sha256`. Re-read after each. Exact permissions, reviewer, scope,
policy revision, approval, queue evidence and charged work are rechecked.
Changes require review. A failed apply can be reviewed again. A committed
maintenance apply records only the normal intake pause. Follow the
maintenance controls for drain, registration removal, handoff and verified
return. Even an expired window cannot automatically resume a server.

An optional short-window route requires an independently verified operator
signature on the grant. In the private operator signing environment sign
compact UTF-8 JSON of the array
`["team-short-window/v1",operatorLeaf,generation,requesterLeaf,repository,expiresUnix,priorityCeiling]`
with the actual values, numeric fields as numbers, no trailing newline.
Use Ed25519, ECDSA with SHA-256 or RSA PKCS#1 v1.5 with SHA-256 matching
the operator certificate. Provide hex signature bytes in `signature_hex`
and the positive `priority_ceiling`. A `priority` approval additionally
requires at most one hour, observed demand, headroom, improved placement
and no identified displacement. This route still requires a separate
operator and explicit apply. No rule grants infrastructure authority.

### Readback examples

These sequences illustrate synthetic decisions. They are independent of
any installed writer.

| Event | Requester | Reviewer |
| --- | --- | --- |
| Submit A at 41, approve B at 42, apply C at 43 | See 2 → 3 until the stated end and the three operations | Check target, active charges, wait coverage, one additional fit and approval digest |
| Reply for C lost | Refresh and find C at 43 | Identical retry returns success for C with no second application |
| Saved policy edited at 44 | Conflict, temporary authority withdrawn | Read saved limit and current revision. Resolve independently and record reconcile D |
| Window ends without edits | Expired, previous cap applies | Confirm charges remain. Record reconciled separately |
| Reject maintenance E | See reason and rejection sequence | No pause or maintenance record created |

A temporary increase is an effective limit over the saved policy. The writer
checks it during planning and inside the shared admission transaction.
Expiry, a grant replacement, a generation change, a saved broker revision
change or disabling team access stops its use. Even an unrelated policy edit
requires fresh approval and is preserved. The requests worker journals expiry
and conflicts separately. An unavailable worker cannot extend authority.
Use `reconcile` after inspecting the resulting state. A maintenance plan still
in progress prevents reconciliation of its applied request.

## Why a job is waiting

In **Team access**, developers and repository administrators can read up to
128 currently queued jobs in their own repository. Select the full attempt.
Repository administrators can jump to the request form without replacing
an unfinished draft. On the fleet console choose **Why is this waiting?**
in Jobs, or open the exact operation timeline. Return restores the source
control when still mounted. Open team access in a separate tab to retain
operator filters and drafts.

The source, numeric repository, workflow, run, attempt and job are decimal
strings or an exact source label. The active reader maps to one GARM
repository. Ambiguous jobs and conflicting attempts withhold estimates.
A stock decision with fewer keys is context for a unique queued attempt.
It never establishes ownership. All candidates are checked against current
scope, workflow and policy. The earliest evidence expiry bounds the view.
Reported competitors are a bounded count of proposed assignments. A
single-limit preview sets only that ceiling to used plus required, leaving
every other predicate and charge in place. It cannot predict actual dispatch.

| Synthetic case | Scoped result | Operator follow-up |
| --- | --- | --- |
| Two of two repository slots charged | Temporary contention, try three | Check competing proposals and the service target |
| No matching label set | No fit | Review approved stock pool tags |
| A 4 GiB profile on 2 GiB hosts | No fit even when empty | Review the size and each commissioned host budget |
| Inventory expired | Evidence unavailable | Obtain a fresh post-barrier inventory |
| Cap raised to three while the only lane remains charged | Occupied lane remains | Inspect the exact original in its timeline when identified |

The operator may inspect linked originals. Delegates receive no unrelated
identities, owner records or infrastructure controls. Wait ranges are
additional estimates with sample counts. Neither expiry nor predicted
completion releases any runner.

On Team access, read the repository queue and filter by workflow. Open a
waiting job and choose **Responsible team** to recheck current access and
focus the scoped administrator guidance. Return to the job and then to
the filtered list. Missing jobs clear the list. A changed or denied team
read clears editors and details. A new access read discards drafts.

Use **Prepare support evidence** for an aggregate-only report. Choose the
counts to include and inspect the JSON. Copy and download both recheck the
scope and selected values. A change requires a fresh review. The separate
scope export contains authorized detail and is unsuitable for general support.
