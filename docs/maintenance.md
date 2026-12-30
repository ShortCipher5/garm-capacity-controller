# Server maintenance

Opt in with fleet dashboard `maintenance: true`, the guarded inventory reconciler and the management token. Open `/#maintenance` using the enrolled operator certificate. This is a writer workflow for controlled DIR hosts. It does not authorize physical access or changes to installed services.

1. Select up to 16 enabled hosts and a handoff window of at most 30 days. Preview includes every competing charge, affected scopes and alternative routes matching repository, workflow and size with current independent headroom. Unknown approvals show as unverified. The preview supports 512 affected workflow rows. Review again after policy, workflow, plan or charge changes.
2. Pause immediately moves these hosts to draining in one writer operation. Other host-mode edits for the selection are locked. One workflow can be active at a time. Before handoff, cancellation ends the workflow and leaves the hosts draining. Use a separately reviewed host activation to reverse a cancelled pause.
3. Check drain, then verify cleanup. A fresh barrier precedes every collection. Stock rows including pending creates, active or withdrawn generations, unresolved lanes and any remaining charges block handoff. Started originals observed in this workflow also require their canonical release and delete claim. Every successful inventory during maintenance retains the identities of observed stock rows, including pending creations, in the same reconciliation transaction. Even if a row later disappears, its exact original must have proof of release. An unmatched pending row holds the workflow. Late jobs finish through normal handling. See [runner recovery](runner-recovery.md) for completed work with uncertain retirement.
4. Handoff repeats the checks during the chosen window and disables the selected hosts together. No automatic changes occur at the end of the window. Revalidate after maintenance and separately authorize return. Each action collects again and checks health, binding, current scopes, pressure and runtime permission. Changed boot identity may require independent recommissioning.
5. After a lost reply refresh history before retrying. The last 40 transitions show operation IDs. The full journal retains actor, generation and review chain. POST to `/admin/api/v1/maintenance` requires the same origin, management bearer and certificate. Exact operation retries use the active writer ledger. Keep the feature enabled until the workflow is cancelled or returned.

## Idle registration limitation

The controller has no supported conditional idle deregistration authority. A paused host can still accept assignments through registered runners. Wait for the stock lifecycle to remove the registration after independently fenced retirement. An idle runner that never receives a job may block indefinitely. Never force-delete it or infer clearance from a missing list row, a timeout or a restart. See [job-safe retirement](job-safe-retirement.md).

A preview with an unverified workflow or no independently fitting alternate
for any selected repository, workflow and size shows impact without issuing
a pause review. This also applies to team maintenance requests. A new inventory
epoch or audit event invalidates a prior review even if free slots look
unchanged. Review again before pausing. Fleet readiness remains independent
of local revalidation and return. These checks do not deregister idle runners.

Review the captured CPU, memory and disk size alongside each workflow.
A reused profile name can refer to different sizes on different pools.
Only a matching commissioned size with independently available headroom
counts as an alternative. A prospective lane contributes its sealed size
to the requirement and cannot supply an alternative before activation.
