# Batch scheduling preferences

Enable policy documents on the active management listener. Use **Batch scheduling preferences** with the fleet operator certificate and management token. Choose one target type and field for up to 32 items per review. Changing the type clears the selection and template. No server lifecycle, activation, credentials or destructive operations are offered.

| Type and override ID | Fields and exclusions |
| --- | --- |
| Repository UUID | Weight (1 through 1000000) or priority (0 through 1000000). Optional separate owner handoff. |
| `group/<uuid>` | Outer group weight or priority (0 through 1000000). Zero restores the scheduling default for that field. Subdivisions inherit ranking. Every member host must be within authority and free of maintenance locks. |
| `host/<id>` | Lower the server budget's runner count with `runners`. Use a positive value up to 1000000 that covers all retained charges. Locked hosts and increases are excluded. Forward rollback can restore the previous value under the same commissioning checks. Use the full document review for any other increase. |

Set `TargetType` to `groups`, `hosts` or `repositories`. Omission selects repositories for compatibility. For example, a host template `{"TargetType":"hosts","Field":"runners","Value":3,"Overrides":{"host/fixture":2},"OwnerStep":false}` reduces selected four-slot hosts to three except fixture. If fixture retains three charges, it is excluded. A group weight review of two outer groups excludes one containing a maintenance-locked host. Review the other group's pools and charged work before applying. Host and group changes are ledger-only. A subsequent manual change to that same field excludes the target from forward rollback.

Filter by pool, host or target ID, select distinct rows and review mixed values. Paste a previously exported template or edit the JSON. For example, apply a weight of two with one override.

```json
{"Field":"weight","Value":2,"Overrides":{"11111111-1111-4111-8111-111111111111":3},"OwnerStep":false}
```

Freeze reloads the selection. The preview binds site, generation, document and broker revisions, operator, plan identity, all proposed and excluded targets, host dependencies, allocations, prior plan and the expiring queue comparison. Inspect current versus proposed outcomes, omissions and lower bounds. Missing traces do not establish improved service. A changed revision requires a fresh preview. Compatible items, policy readback and plan receipts commit in one immediate ledger transaction. Inspect the latest plan before retrying a lost acknowledgement. The plan ID is the application operation. Historical operations remain in the protected journal.

## Independent handoff

When a separate repository owner maintains a scheduling preference mirror, provision a distinct trusted Ed25519 public key under `fleet_dashboard.evidence_keys` keyed by `repository/<uuid>` (lowercase hex). Keep signing authority elsewhere. Set OwnerStep to true before freezing. An absent public key excludes that target. The separate owner decides whether to accept, apply and verify the proposed preference through their own approved process. No controller transport runs that process.

Reserve one handoff, then export the exact scoped file after a fresh access and dependency read. The saved operation becomes unknown before download. The recipient must check site, generation, current revision, authorization, maintenance, operation and attempt before acting. Repeated exports have the same identity. After authoritative readback, sign the ASCII hexadecimal challenge for exactly one outcome. Recompute it as SHA-256 of the compact Go JSON array of domain `owner-preference/v1`, site, numeric generation, applied revision, plan ID, repository UUID, field, numeric value, operation, numeric attempt and outcome. Supply the lowercase hex signature. Completed and refused are terminal. Only retry_safe attests verified non-execution and permits another attempt on the same operation. A lost reply stays unknown. Do not infer non-execution from timeout.

Pause or cancel pending steps. An unknown item still needs readback. If the policy changes, cancel undispatched work before a new review. Keep evidence keys available for outstanding receipts. A changed generation needs separate custody reconciliation. Forward rollback of the latest settled plan starts from today's document, changes only still-matching owned fields and requires a separate handoff for a previously completed owner step. It never releases capacity.

## Synthetic reconciliation

Freeze six targets. A is outside authority and B depends on a locked host. A concurrent policy edit invalidates the first review, leaving zero committed. Refresh and confirm the same exclusions. C through F commit together. C's owner confirms, D refuses, E loses the reply, F waits. The frozen six reconcile to two exclusions plus four ledger edits, with one completed, one refused, one unknown and one pending owner step. Restart preserves E's challenge. Pause then cancel F. Resolve E by signed readback. A subsequent edit to C's weight excludes C from undo. Independent owner effects have no distributed rollback guarantee.
