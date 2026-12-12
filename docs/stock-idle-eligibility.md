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

The compatibility decision is pending owner confirmation. Positive registered
spares on guarded DIR would require independent pre-assignment eligibility
and positive withdrawal authority for a runner with no job. No such authority
has been qualified. A possible separate optimization is unregistered storage
preparation. It would require its own reviewed durable charge before any
effect, an atomic transfer to a freshly checked real job, and independent
retirement proof even if no job ever arrives. No such mode is enabled.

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
GARM_EXPANSION_BROWSER_ASSETS="$PWD/web/dist" go test -race -count=1 ./cmd/capacity-tier1-writer -run '^TestActiveFleetExpansionBrowser$'
```

The stock fixture uses a local writer and synthetic stock, GitHub and ZFS
authorities. It covers a job-free grant, replay without a second charge,
pause and resume, lost START acknowledgment and restart. A compatible job
uses the existing idle supply. A different repository waits under a shared
cap of one, then wins ahead of further warm capacity after exact retirement.
The browser checks a newly commissioned workflow-bound pool in an existing
and a new group. Installed acceptance remains separate for each backend.
