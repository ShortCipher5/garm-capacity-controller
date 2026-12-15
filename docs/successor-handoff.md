# CJ handoff · first original and successors

**#948 remains the installed record.** Main `5fa50997` includes #982 and #1029. A host carrying only `prospective_birth` will not replenish. After its signed initial reservation, the promoted route can serve the exact original under custody and fence checks. Neither promotion, release nor restart grants standing approval. Two hosts can therefore complete A1 and B1 while A2 is still barred.

**Pilot concern.** Earlier binaries can consume all reserve attempts waiting for this decision. Preserve existing journals. Never reset an exhausted or ambiguous attempt from a missing dashboard row. Reconcile the operation, reservation, generation, owner, custody and fence with the writer. A separate grant-planning problem occurs when an older uncommissioned successor wins over a different job that already owns the slot. The [local regression](../internal/tier1writer/turnover_continuity_linux_test.go) exercises this collision. No pilot changes are requested.

## One-time transition for an approved installation

Perform these steps only through the established installation roles. The commands below are references for the corresponding private environments. Keep files local to the appropriate role with owner-only access. Transfer only independently reviewed evidence through the site's approved process.

1. Identify the original scope, boot, host, pool, repository and workflow. Retain the exact onboarding configuration used by the signed commission. Have the respective operators collect fresh custodian, storage exclusion authority and generation fence preflights for the original while those authorities can be observed. Use the three configured report locations. Verify the evidence and provenance independently. File summaries alone cannot prove current physical custody.
2. On a birth-only setup, preview with `capacity-dir-onboard complete-birth "$ONBOARDING"`. Inspect missing items. Before completion the setup check itself is expected to be outstanding. A failed check, different boot or mount discrepancy requires investigation. Do not rerun physical setup to clear it. Under the existing setup approval, use `capacity-dir-onboard complete-birth --apply "$ONBOARDING"`. This completes only the original host setup record, with no new storage allocation. After an interruption repeat the preview and check the saved record. A completed record from this operation is idempotent. Hosts already fully set up can proceed directly to the check.
3. Obtain a successful `capacity-dir-onboard check "$ONBOARDING"` report. Check the host, mode and digest against the writer pin. Preserve the original writer file. For a separately authorized host, stage a private proposal changing **only** its entry in `guarded_dir_rollout.admitted_hosts`. Remove `prospective_birth` and set both `eligible` and `commissioned` true. Keep the template, identities, numeric allowlists, signing, storage and custody settings intact. Do not change other hosts.
4. Compare original and proposal offline. Save the output alongside the owner decision and check reports, with matching file digests.

   ```sh
   umask 077
   capacity-tier1-writer review-successor --host "$HOST" \
     --current "$ORIGINAL" --proposed "$PROPOSAL" --onboarding-report "$REPORT" \
     --decision-record "$DECISION" > "$NEW_RECEIPT"
   ```

   Use a new private receipt path. To resume, repeat the comparison with the same original files and decision record, adding `--resume-review "$NEW_RECEIPT" --config-copy "$READBACK"` and omitting output redirection. A changed decision or unexpected configuration stops the comparison. `original_file` and `proposed_file` refer only to the supplied offline copy. Neither establishes what is running.

   The command reads private files only. It does not verify signatures, grant authorization, open a ledger or install a file. A changed hash requires review again. Separately run the existing writer `serve --check-config` with the intended approved flags and proposal. Retain the independent writer approval and evidence in the installation record. A restart without the changed approved policy remains prospective.
5. Use the existing pause and maintenance procedure. Preserve all unresolved obligations. Confirm the installed file still matches the reviewed original, then have the authorized operator apply the approved file and restart the canonical writer under its existing identity and lineage. A recognized proposed digest on resumption calls for readback, never a duplicate operation. Recheck active readers and fresh inventory, pool ownership and normal pause state before separately approved resumption. Verify successor reservation, original identity and terminal release using the authorized workload. An approval on A cannot commission B.

## Compatibility and recovery

Deploy only as a separately approved coordinated update. The writer can return an optional `successor_held` planning flag and a specific reserve conflict. Update consumers of planning responses, including the provisioner and grant broker, before enabling the updated writer. Strict older readers may reject an added field. Keep the writer, gateway and host tools on the reviewed compatible build. No new ledger migration or credential is required. The optional [archive lookback](producers-983.md) requires a writer configuration reload by restart. Leave guarded idle disabled.

Use consistent [backup and restore](backup-restore.md) facilities and keep the recovered ledger disabled. Preserve original journals, signed receipts and unresolved charges independently of the writer snapshot. For rollback pause new claims, retain the newest evidence, remove incompatible optional settings and review binary and archive compatibility before restoring older readers. Never revert a ledger to undo a policy decision. Keep #904 inputs, #892 ZFS evidence, #939 owner choices and #53 production approval separate.

## Source integration

Review the entire branch `work/fleet-turnover-983` against `origin/main`. The first ten candidate commits through `06421e038` are ancestors. Integration commit `3fce7514` brings in published main `5fa50997`, including #982 and #1029, without conflict. The subsequent overlapping paths are the writer CLI (new offline subcommand), the lane reserve handler (specific refusal), and the daily view (readiness). Retain all three changes alongside the merged fixes. #1030 is documentation only. If it lands separately, retain one copy of the strategy and preserve the implementation checkpoint.

The installer should compare the exact reviewed tip after fetching both branches and confirm the current main is still an ancestor. If main advances, check the resulting integration in a new disposable checkout. No cherry-pick of CJ's work, migration replay or new approval is implied by this comparison.

```sh
git fetch origin main work/fleet-turnover-983
git rev-parse origin/main origin/work/fleet-turnover-983
git merge-base --is-ancestor origin/main origin/work/fleet-turnover-983
git diff --stat origin/main...origin/work/fleet-turnover-983
```

The gateway's aggregate lane readiness is a service gate. **Overview → Server utilization** shows the separate writer policy for each known host. First launch only means the initial scope remains pending. Successor approval required means the original was promoted and the host policy is still prospective. Full host policy configured still requires current inventory, an eligible route and independent evidence for each operation. **Writer policy unknown** means no recognized matching policy observation was available.
