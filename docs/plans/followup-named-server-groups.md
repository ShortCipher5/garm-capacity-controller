# Manage named shared-capacity server groups

Status: implementation submitted for review; not deployed or qualified on live infrastructure.

## Scope

Reuse canonical global/host/pool budget and policy editing (#23, #128, #134) and the shared-capacity handoff (#394). Add named groups as a real operator workflow, not a second capacity ledger.

## Requirements

- Create and edit groups, eligible host and repo/pool membership, and runner-slot/CPU/RAM ceilings. Version decisions and show pending changes, effective constraints and charged usage distinctly.
- Compile group settings into the existing policy and shared-cap path. Do not double-count any host across groups or treat a membership edit as released capacity. Prefer nonoverlapping host membership initially unless canonical reservations safely support overlap.
- Refuse unsafe moves/deletion while charges or unresolved operations remain, or preserve those charges explicitly; revalidate policy and current membership at the transaction boundary.
- Show inactive or preview-only status until actual group enforcement is qualified. Do not configure groups by changing unrelated stock GARM pools.

## Acceptance

Fixtures cover two groups with multiple hosts/repos, conflicting membership, active charges, stale edit, restart, shared cap under concurrency and readable UI for pending vs effective policy.

## Estimate and release boundary

2–4 engineer-days if the shared-cap allocator contract is available. Engineering estimate excludes rollout and access lead time. Build against disposable fixtures; no live infrastructure, GitHub installation, or production mutations are needed for this PR. Keep stock GARM and existing queue/runner ownership. Mark any unimplemented or unsupported path plainly; do not mistake a fixture or plan for active capability.

## Implemented on this branch

The management UI's **Repository capacity policy → Shared server groups** section edits a local SQLite policy (not stock GARM pool settings). A group has a stable UUID, a display name, eligible host membership, entire repositories or individual member pools, and ceilings for CPU (millicores), RAM (MiB), disk (MiB) and runner slots. An optional per-profile limit applies across all member pools mapped to that size. Zero CPU, RAM or slots pauses growth. Zero disk retains the independent global, host and pool disk budgets. A blank profile limit uses the overall group limits. Set a profile limit to zero to pause that size. Review draft changes, save with the separate management token, then reload to verify. Saved charge/limit totals are historical obligations, not measured utilization; global, host and pool budgets still bind.

The allocator prefers eligible queued jobs over warm-idle demand. Higher repository priority wins among fitting jobs. In a policy using priorities, a job that has waited 30 minutes takes precedence, and eligible aged jobs are considered oldest first. Equal priorities share resources by repository weight and current charged CPU, RAM, disk and slots. A running job keeps its allocation. Both the allocator and the atomic ledger consult this policy. A dedicated host contributes its physical subtotal, including unused grants, unresolved inventory and overhead. A shared host contributes the charges from each group’s member pools. Unattributed overhead remains charged once against the host and global physical budgets. Each repository or pool belongs to at most one outer group and one nested scaling group. Direct reservations, placement and grant creation check the group; redemption substitutes for the existing charge. Rejecting a group limit does not evict an existing runner. A membership edit requires fresh complete ledger observations and zero retained charge on every affected host/pool; reducing a ceiling does not release anything. An old client omitting groups preserves the current partition; an explicit empty list proposes to remove it, subject to those same checks. Legacy direct stock-GARM writes outside this ledger are not covered.

Upgrade order: back up the ledger using its supported SQLite backup, stop existing writers, then upgrade all ledger readers/writers to the same version. This branch allocates schema 32 on main 53eda6b; coordinate with other pending migrations at merge time. Older binaries must not be deployed over the upgraded database.

No production route, live server, GitHub installation, or external provider is changed by this branch. Separate shared-capacity deployment qualification is still required.


An active writer permits an operator to add a named scaling group within a
commissioned group and select its eligible servers and repositories or pools.
The parent ID is saved with the policy revision. Each pool can be in one
scaling group in addition to its commissioned group. The nested group may
restrict an enrolled route and cannot create a native route. Both groups'
resource and per-size limits apply to each reservation, grant and placement.
The dashboard shows each group's subtotal. A runner in the nested subtotal is
already included in the parent and host totals. Moving a pool with retained
charges requires those charges to clear first. A cap can be lowered while
runners are active. A saved zero limit blocks new work in that dimension.
