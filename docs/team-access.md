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
