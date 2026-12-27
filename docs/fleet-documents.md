# Reviewed fleet policy as code

Enable `policy_documents` on the writer fleet dashboard with management access configured. Open `/#fleet-document` using the enrolled operator client certificate and management token. The [team roles](team-access.md) have no implicit right to manage site policy. Disabling the endpoint leaves committed settings in effect.

## Version 1

Start from a normalized export. The document is a complete replacement. Keep operational secrets, trust material, registrations, stock credentials and ledger backups outside it.

| Field | Contract |
| --- | --- |
| version | Integer 1 |
| server_budgets | Map of commissioned server IDs to cpu_millis, ram_mib, disk_mib and runners. Cannot exceed commissioning limits. |
| profiles | Active catalog keyed by name with the same four fields and one runner per entry. CPU is a positive multiple of 1000. Removing an unreferenced entry deletes it. Retired names cannot be reused. |
| broker | Existing broker document with revision zero. The CAS revision travels separately. Preserve repository and pool IDs. Includes groups, subdivisions, quotas, [placement](placement-strategies.md) and [targets](queue-targets.md). |
| workflow_pools | Map of GARM repository UUID to a map of decimal workflow definition ID to commissioned pool UUID. Use an empty object for no overrides. Explicit operator preferences precede team preferences. |
| alerts | Optional object containing queue_seconds (1–86400), free_percent (1–99), stage_seconds (60–43200), temp_growth_mib (1–1073741824) and anomaly_percent (0 or 10–200). Requires the local incident monitor. Omission restores its installed thresholds. |

Budget and broker changes use the commissioned writer checks. Configuration cannot activate a stopped registration. Changing catalog dimensions leaves captured execution recipes and charges intact. Workflow preferences only choose among eligible equivalent templates. The monitor rereads committed thresholds on its next evaluation. The planner reads preferences with its next ledger snapshot. Status reports unavailable routes and absent monitor support separately from drift.

## Linux CLI

Build `./cmd/capacity-policy` with the same toolchain as the writer. Use an owner-only working directory and umask 077. Supply flags before the command. Every command takes `-origin` with an HTTPS origin plus `-ca`, `-cert`, `-key` and `-token-file` paths to private files. No credentials are command-line values. Validation uses the authenticated writer so it can check actual dependencies. The console uses the same API at `/admin/api/v1/fleet-document`.

1. Use `export` to write normalized JSON to stdout or `status` to include the site, revision, drift and the latest 100 committed operation references.
2. Run `-file desired.json validate`, then `-file desired.json diff` for the full before and after documents. Use `-file desired.json dry-run` to save a private review file. Source JSON is bounded to 440 KiB. Unknown, repeated and case-folded fields are rejected.
3. Inspect the review. Run `-file reviewed.json apply` with that exact plan. The CLI repeats the preview and compares it with the reviewed result. The writer binds the canonical change to the caller, site, generation, revision and operation ID. Changed policy requires new review.
4. To roll back, run `-before OPERATION rollback` to generate a new plan for the configuration immediately preceding that operation. Review all intervening changes. Apply the new plan normally. No ledger state, charges or credentials are restored.

Dry runs execute validation and the proposed writes in an immediate transaction that always rolls back. Apply commits the document history, audit and management changes together after exact readback. A rejected change leaves no partial ledger edits. If a response is lost, inspect status for the original operation before attempting another change. Startup and subsequent reads use the committed journal. Out-of-band changes appear as drift and require a new comparison. Never reapply automatically after an uncertain outcome.
