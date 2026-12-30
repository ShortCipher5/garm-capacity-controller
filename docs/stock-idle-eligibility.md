# Idle capacity and workflow eligibility

## Site decision for #924

The safe default is zero. Keep stock minimum idle at zero on every
workflow-bound DIR pool. Use independently commissioned pools, approved
numeric workflow definitions and queued-job provisioning. The fleet editor
shows the saved target, effective zero, original size and compatibility
reason. It permits clearing a historical positive target. A disabled input
cannot make a stock runner stop accepting work.

At the pinned [stock Garm source](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/runner/pool/pool.go#L1561-L1590),
minimum idle calls the runner constructor with no job. The
[in-progress handler](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/runner/pool/pool.go#L575-L588)
explicitly handles assignment to a job other than the one that triggered
creation. A pool match cannot prove which workflow GitHub will assign.
An idle observation cannot prove that the runner is withdrawn, or that no
job can reach it during retirement.

The owner selected option 2 in [#924](https://github.com/ShortCipher5/garm-capacity-controller/issues/924).
Compatible stock routes may keep registered idle runners. Guarded DIR
registration still requires an approved queued workflow. A separately
reviewed optimization can prepare storage before a job arrives.

## Unregistered DIR preparation

This capability defaults to off and awaits independent site qualification.
One independently commissioned concurrent pool can request zero or one
prepared original. Multiple pools on a host share its physical limits.
The immutable activation pins a separate Ed25519 public key for each
eligible pool in `dir_preparation_keys`. The pool-scoped birth process
requires initial commissioning, the expected writer lineage and a protected
`preparation_seed_file`. Keep that seed local to the host. Never include
private keys in the activation, review evidence or backups of UI settings.

After approved enrollment, use the pool editor to set `min_prepared`.
The allocator prioritizes queued work. Before allocating a file the writer
charges the full CPU, RAM, disk and runner slot to the pool, host, repository,
group and global budgets. The host allocates and formats the backing file
without attaching a loop device, mounting it, starting a guest or
registering a runner. A signed host receipt establishes readiness. Prepared
originals contribute no registered idle supply.

A new lane requires the usual fresh job, workflow and placement checks.
The writer transfers the exact charge in the reservation transaction. The
host must adopt the same backing image under its original custody record.
A failed transfer leaves capacity held. Recovery uses the exact request
key, generation and original receipt.

Set the target to zero before drain. Keep the writer and commissioned host
available until a signed withdrawal closes the unused original. An interrupted
preparation stays charged. The host can seal an unstarted operation under
the original lock. If formatting finished before cancellation, the host
must verify its journal and remove the exact unused image. A partial or
inconsistent journal requires independent reconciliation. A timeout,
restart, missing file or empty runner list cannot free capacity. Check
outstanding charges before detachment or writer handover.

## Ordinary stock routes

The active planner considers the larger of the saved soft target and
observed stock minimum, bounded by the saved and observed maxima and the
remaining shared budgets. Queue demand has priority. Stock Garm creates
the runner. A grant by itself does not start one, so align the stock minimum
through the site's authorized stock configuration. The controller cannot
promise a spare solely from a higher saved target.

An unused grant, a runner starting, an idle runner and a busy runner are
distinct states. Each original counts once. A registered runner reserved
for a particular workflow is unavailable as spare supply to another job.
Pause stops new grants. Lowering a target stops requesting surplus warm
capacity. Neither operation withdraws an existing runner from GitHub.
Keep busy and ambiguous originals charged. Preserve the original writer,
custody and provider routes until authoritative retirement, including when
the stock service requests deletion of an idle runner. Where an unused
runner lacks positive retirement evidence, hold it for recovery.

## Reproduce locally

Run from a Linux checkout with CGO enabled.

```sh
go test -race -count=1 ./integration/offlinestack -run '^TestTier1ActiveStockWarmIdleAndQueuedPriority$'
go test -race -count=1 ./internal/brokerinput -run 'TestActiveStockIdleFloor|TestExclusiveJob'
(cd web && npm ci && npm run typecheck && npm run build)
GARM_TURNOVER_BROWSER_ASSETS="$PWD/web/dist" go test -race -count=1 ./internal/tier1writer -run '^TestPreparedOriginalRequiresPositiveProofAndExactDemand$'
GARM_EXPANSION_BROWSER_ASSETS="$PWD/web/dist" go test -race -count=1 ./cmd/capacity-tier1-writer -run '^TestActiveFleetExpansionBrowser$'
```

The stock fixture uses a local writer and synthetic stock, GitHub and ZFS
authorities. It covers a job-free grant, replay without a second charge,
pause and resume, lost START acknowledgment and restart. A compatible job
uses the existing idle supply. A different repository waits under a shared
cap of one, then wins ahead of further warm capacity after exact retirement.
The browser checks a newly commissioned workflow-bound pool in an existing
and a new group. Installed acceptance remains separate for each backend.

For an isolated storage measurement on Linux with an ext4 test directory
and root-owned `/usr/sbin/mke2fs`, run the following separate test.

```sh
go test -race -tags disposable_ext4 ./internal/dircustody -run '^TestDisposableExt4Preparation$' -count=3 -v
```

The test creates a private 64 MiB regular file. It invokes the formatter on
the exclusive file descriptor and verifies the same inode at handoff.
Three local runs moved 36–111 ms of allocation, formatting and sync before
demand. Handoff took 31–51 ms with zero further formatter calls. Device
and host effects were fixtures. Measure full job startup independently on
an authorized installation with the intended sizes and storage.

When a reduced repository, profile, group, pool, host or global limit leaves
too many charges, affected preparations cannot transfer into jobs. The
planner selects an unused original for withdrawal, preferring unfinished
work and then the lowest pool ID. It waits for signed confirmation before
requesting another reduction in that budget. Jobs keep their original
charges and can finish.

If low storage headroom prevents a fresh inventory, set the affected
minimum to zero or drain the host. With verified stock ownership and the
original charge, the allocator can still request withdrawal. The host
requires its existing commission seal and every other identity and custody
check. Only withdrawal tolerates the low headroom. The inventory hold
continues until a fresh post-barrier observation succeeds. Suspended
approvals block new preparation work and permit confirmed cleanup.

## Diagnose one waiting job

Open the repository queue in descending known wait order and select the oldest job. A stock decision now records registered idle, busy and creating counts separately from prepared storage and planner-available idle. Older records lack these counts. An exact idle match is a planner correlation only. Workflow permission and commissioned route come first, followed by scope status, complete supply and the job match. A route can be a cold fit even with no idle runner.

For each candidate, compare one requested job against the preceding minute of stock decisions for the same policy, pool, host, group and profile. A shortfall persisting for 15 seconds with observations at most 30 seconds apart is sustained. A stale match or missing observation cannot clear a warning. A fresh match can. Gaps interrupt continuity. This is a bounded diagnosis, with no persisted alarm or inferred recovery outside the window.

At d10bb61 the idle count in the archive described planner availability. In the synthetic scope fixture a visible registration can have zero planner availability, while another lane has zero idle and a cold fit. The supply window fixture contrasts a stale match and a data gap with fresh recovery. Verification and installed behavior remain pending. Stock minimum idle on workflow-bound pools stays zero.
