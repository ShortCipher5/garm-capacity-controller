# Multi-repository and server management

## From App selection to observed work · #1009–1012

Use the [App and commissioning sequence](operator-handbook.md#one-installation-several-repositories). One personal or organization installation can cover several selected repositories. Each repository needs its own registration check. A second repository never inherits the first repository's approval.

1. In **Repository catalog**, select two entries and check them together. Save the onboarding checklist before leaving the page. Resume fetches the current authorized list and compares identity fingerprints. The link count is historical. Recheck every native UUID through **Servers**.
2. Refreshing the catalog compares the previous open checklist to the new listing before clearing the active selection. A renamed entry keeps its numeric identity but needs a fresh name check. A different owner requires App and registration review. Reuse of a prior name by another numeric ID confers no assignment. A missing listing can mean access loss. A single-owner App often cannot observe a transfer destination.
3. Inspect previous group, charges and workflow/job rows when those feeds were loaded and correlated. Review the original pool links, pause new claims and check registered idle work before removal. Retain unknown originals until authoritative reconciliation. Historical activity remains attributed to its original identities.
4. In **Scaling groups → Configuration health and repository changes**, review mappings, size bindings, eligible hosts, paused ceilings, unused groups and charges above draft limits. Load matching scaling limits to check stock observations. Recent waits are a bounded set. Confirm seasonal use, approved workflow membership and retirement separately with workflow owners.
5. In **Review group defaults and exceptions**, select the group and check only repositories inheriting this change. Blank fields and unchecked rows keep local values. A size filter scopes pool changes. Changing a repository across split memberships requires separate review. Guarded pools skip registered idle defaults and preserve independent preparation settings. The preview rejects the entire copy on any invalid combination.
6. Copy into the local draft, compare queue order, review the complete diff and use the standard save control. A template never creates a workflow authorization or a profile binding. Confirm actual assignment in the writer's Jobs and Job archive views.

## Recover work · #1017

On a private browser choose **Save or resume policy plan** for a valid unsaved draft. **Save or resume group defaults plan** stores template fields and exceptions separately. **Reserved server headroom** and **Host budget** use **Save or resume host budget plan**. Each encrypted plan has its own single slot on this console origin and a seven-day lifetime. Use an independent passphrase of at least 12 characters. Discard removes that slot. Expired plans are refused and removed when unlocked. Changes on other devices do not roam. Tokens, review approvals and host audit reasons stay out of the saved plans.

Resume a policy against a fresh read. An unchanged base permits scalar draft recovery. Structural edits need fresh membership review. A newer revision exposes original, current and proposed fields for deliberate reapplication. Review host ceilings against the latest snapshot, target, writer generation and detected or commissioned totals. Conflicting budgets need manual re-entry. Neither path initiates a write.

After a lost response use **Check save outcome**. An exact succeeding policy confirms matching values only. For active writers use **Recover a reviewed policy change** to verify the original operation with the separate management credential. The operation ID is kept in the tab's session storage by writer generation. No automatic retries occur. Keep the original ID independently until confirmed. A missing receipt or missing observation is unresolved.

## Servers and replacement · #1013–1016

Inspect an approved SSH target again after interruption. The console compares the current Incus, storage, monitor, bridge and backend categories to the previous inspection of that target in the current session. The current inspection determines available actions. Preserve operator-managed dependencies, resolve incompatible versions separately and retain all unresolved setup holds. Reinspect after a manual change. DIR approval never transfers to ZFS.

In discovery, review observed guests, operating reserve and selected storage independently. **What limits each size?** includes the proposed runner cap. For example, a 4 CPU, 8 GiB host with 1 CPU and 2 GiB held back, 40 GiB of reviewed disk budget and a four-slot ceiling fits two 1 CPU, 2 GiB, 20 GiB runners. Disk binds first. With an additional 2 GiB of RAM reserved the same two fit by both memory and disk. Unknown usage, unverified storage and inode pressure each need separate evidence.

In **Servers → Rehearse server replacement**, select different original and candidate IDs. Load matching scaling limits, then check pools in display order to model one additional runner per pool against the candidate's remaining budget. Existing charges stay on their original hosts. Review sibling routes, preparations, retained jobs and blockers, then simulate an unavailable replacement. A staged cutover retains the original until separate verification. The single-window comparison reports configured slot-hours at risk. Neither calculation predicts actual downtime or authorizes retirement.

## Local checks

From `web` run `node --test src/broker-policy-assistance.test.js` and `npx playwright test policy-recovery.spec.js --workers=1` with the disposable fixture. The browser checks a preserved exception, passphrase recovery, single lost reply, exact readback and independently restored host budget. The broker response is intercepted locally. The host draft uses the disposable overview. No remote App, GARM or SSH operation is part of the exercise.
