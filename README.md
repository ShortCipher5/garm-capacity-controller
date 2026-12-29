# Garm Capacity Controller

See the [current integration review and outstanding evidence](docs/integration-review.md) for the merged source, synthetic results and remaining site decisions.

For the installed boundary, see [CJ’s commissioning checklist and lifecycle evidence](docs/commissioning-handoff.md). The #907 closure leaves witnessed acceptance outstanding.

A lightweight Go control plane **above [Garm](https://github.com/cloudbase/garm)** for GitHub Actions runners on multiple [Incus](https://linuxcontainers.org/incus/) hosts, with a React management view and durable SQLite capacity ledger.

> **Experimental, not production-qualified.** The [stock GARM release path](docs/stock-scaling-release-boundary.md) observes demand and capacity across pools and offers an optional read-only scaling preview. GitHub queues jobs; stock GARM creates, assigns and retires runners. The preview neither changes pool settings nor enforces a fleet quota. The separate experimental gateway/provider path is tested against authenticated fixtures and defaults to provisioning off. Neither path is qualified for production activation.

## Operator console and unattended runner candidate

Start with the [operator handbook, screenshots and CJ commissioning handoff](docs/operator-handbook.md). Use [daily fleet operations](docs/fleet-operations-938.md) to review waiting jobs and measured pressure. Open **Commissioning** to compare setup progress, placement holds and writer readback.

Use **Servers** to inspect and enroll hosts, **Repositories** for native GARM links and lifecycle, **Scaling groups** for shared budgets and **Runner profiles** for runner sizes. **Jobs** and **Analytics** use CI Health to display authorized workflow history and links when its source is configured. The overview distinguishes stale connections, declared capacity and held runners. Notification thresholds are local browser preferences.

The guarded candidate targets stock GARM v0.2.2, Debian 13 / Linux 6.12 and Incus 7.0.2 with ext4-backed dir storage. Its writer reserves resources in the active ledger before requesting host effects. Host-local provisioners retain each operation identity across restart. Jobs require enrolled stock pools and explicitly approved numeric workflows. The default-off host generation service prepares each successor against the writer reservation and independent host fence. The default guarded topology limits each physical host to one live allocation. A [separately commissioned concurrent configuration](deploy/guarded-dir/OPERATOR_RUNBOOK.md#concurrent-dir-pools) allows independent pools on the same server to share physical budgets. Outstanding installed criteria remain in closed issue [#907](https://github.com/ShortCipher5/garm-capacity-controller/issues/907). Guarded registration requires an approved queued job. Eligible pools can separately request one [unregistered prepared image](docs/stock-idle-eligibility.md) per commissioned lane. Preparation defaults to zero and reserves the full runner size. Compatible stock routes can use registered warm idle. A repository can use several hosts when each host has its own commissioned stock pool. The commissioning console saves the pool IDs returned by GARM, and the active console shows placement and retirement against those IDs. Qualifying the full path requires two disposable hosts and their independently commissioned authorities.

- [Install a GitHub App and onboard multiple selected repositories](docs/github-repository-catalog.md)
- [Unattended configuration, generation and recovery](docs/unattended-replenishment-916.md)
- [Fleet console and disposable installation, upgrade and rollback](deploy/guarded-dir/OPERATOR_RUNBOOK.md#fleet-console-and-disposable-upgrade)
- [Product acceptance checklist](https://github.com/ShortCipher5/garm-capacity-controller/issues/919)

## Fleet operator guides

| Task | Guide |
| --- | --- |
| Integrate the console or recover an uncertain write | [Operator and team API guide](docs/operator-api.md) and [OpenAPI 3.1](docs/operator-v1.openapi.json) |
| Investigate retained capacity or trace a job | [Outstanding allocations and operation history](docs/outstanding-allocations.md) |
| Check role coverage and renewal readiness | [Signed certificate coverage](docs/dormant-dir-renewal.md#optional-signed-certificate-coverage) |
| Review start windows, pressure and investment scenarios | [Scheduled reports and operational metrics](docs/operational-reporting.md) |
| Evaluate scheduling changes | [Placement comparisons](docs/placement-strategies.md) and [queue service targets](docs/queue-targets.md) |
| Review and authorize changes | [Scoped team access](docs/team-access.md) and [fleet policy as code](docs/fleet-documents.md) |
| Resume an interrupted retirement | [Original runner recovery](docs/runner-recovery.md) |
| Compare smaller runner sizes | [Bounded profile trials](docs/profile-trials.md) |
| Prepare a host for maintenance | [Drain, verify and return](docs/maintenance.md) |
| Understand refresh and stale data | [Console loading and refresh](docs/console-loading.md) |

The [fleet upgrade tracker](https://github.com/ShortCipher5/garm-capacity-controller/issues/1037) records implementation status. Maintenance can remain blocked on an idle registration. The supported stock interface cannot prove that the runner is still idle at removal time. Admission stays paused until a separately authorized change.

## Why this is needed

Repository pools can each have a sensible `max_runners` while their combined demand exceeds the CPU, RAM or runner budget of a shared host. Updating maxima periodically is not atomic enforcement: two pools can provision between updates, and existing idle runners can accept jobs without provisioning anything new.

The repository also contains experimental gateway, provider and ledger foundations. The following capabilities belong to that separate path; they are not guarantees provided by the stock preview:

- **One global admission transaction** covering global, per-host and pool CPU/RAM/runner budgets.
- **Atomic configured multi-host placement** with [immutable execution settings](docs/durable-placement.md), conservative policy revocation and no ambiguous-create failover.
- **Source-bound normal-pool preparation** with separate route-scoped source credentials, original JIT/SQL row identity and receipt-before-publication ordering. Requires the [explicit patched bootstrap contract](docs/source-preparation-config.md); no positive-agent status-only exception.
- **Durable reservations and one-shot dispatch intents** before physical creation. A lost response remains charged, not retried as a new create.
- **Barrier-first reconciliation** of Garm runners, Incus instances, operations and reservations, including orphans and unknown outcomes.
- **Explicit host enable/pause primitives**, without pretending that pausing claims prevents idle runners accepting jobs.
- **Durable daemon bindings** and fresh TLS pinning to reject known duplicate aliases and backend drift before dispatch. This is not whole-physical-host proof.
- **Credential isolation**: Garm receives gateway-only mTLS credentials, never Incus keys or capacity-ledger access.
- **A real React UI** for allocations, hosts, pools, recorded health, conservative drain blockers and audit events. Separately authorized, reviewed host-mode and budget changes; no mock fallback.
- **Consistent SQLite backup/restore primitives** for offline artifacts. Archives/restores remain permanently runtime-disabled; reconciliation does not activate them.

The guarded fleet console also has a scoped stock repository editor, host lifecycle controls, named group and profile management, measured server history and recorded job usage. Native stock registration uses a guided verification handoff. The unattended writer retains each charge until it verifies retirement of the original allocation.

## Standalone gateway and stock preview

For the standalone gateway, physical deletion and project-observation-based release are blocked by the [retirement safety hold](docs/retirement-safety-hold.md). Provisioning opt-in does not override it. This is not an automatic capacity-recycling implementation.

| Component | Implemented | Remaining qualification |
| --- | --- | --- |
| Admission | SQLite WAL/FULL, `BEGIN IMMEDIATE`, atomic budget/reservation/audit and process-race tests | One authoritative local ledger, not distributed consensus |
| Stock GARM | Scoped demand and runner observations; optional read-only cross-pool scaling preview | No automated pool writes or enforced fleet quota; installed path not qualified |
| Experimental patched integration | Pinned v0.2.1 admission/bootstrap patch, original JIT receipts and API/SQL/AddRunner/poll-to-compiled-gateway tests | Requires the documented patch for this separate path; not the stock release path |
| Provisioning | Verified Incus HTTPS/mTLS, explicit limits, durable at-most-once intent and readback | Experimental opt-in; full physical-host coverage must be proved |
| Reconciliation | Fresh-generation fence and bounded three-source inventory | Incomplete or unbounded inventory keeps admission blocked |
| Administration | Separate TLS read/write roles and responsive React ledger view | Opt-in separate write role for ledger host modes and budgets; scoped journalled Garm settings editor; no registration or retirement button |
| Backend identity | [Immutable daemon bindings](docs/durable-host-bindings.md), transactional dispatch provenance and alias/TLS rotation tests | Legacy charged hosts need unimplemented scope import; hidden projects, multiple daemons per host, raw rollback and external writer fencing remain gated |
| Recovery | Consistent online SQLite backup/restore APIs and operator CLI; NEW-only runtime initialization with independent lineage | Archives/restores remain runtime-disabled; external history/writer fencing and live recovery drills required |
| Cancellation | Atomic never-dispatched tombstones, authenticated provider command and optional Garm preparation-failure hook | No dispatched/unknown-create or physical retirement release |

See [Garm settings management](docs/garm-management.md), [architecture](docs/architecture.md), [service trust and configuration](docs/gateway-service.md), [Garm integration tradeoffs](integration/garm-v0.2.1/README.md), [security](SECURITY.md) and [open acceptance gates](docs/operational-acceptance.md).

For an existing stock GARM deployment, the [observation dashboard](docs/observer-dashboard.md)
can show scoped pool and queue status with optional direct Incus guest telemetry
without enabling admission or management.

## Test without infrastructure

Requires Linux, the Go compiler **1.26.11**, CGO and a C compiler for the pinned SQLite driver. Use a [protected checkout and temporary directory](docs/guarded-dir-scaling.md) with no group- or world-writable ancestors. Native tests create private fixtures inside the checkout, so changing TMPDIR alone cannot correct an unsafe parent. Standard tests need no credentials or live infrastructure.

```sh
go test -race -timeout=60m -count=1 ./...
go vet ./...
gofmt -l .
go build ./cmd/capacity-gateway ./cmd/capacity-provider
```

The multi-package build above checks compilation; it does not install runnable
binaries. To build named local artifacts, including the initialization tool:

```sh
mkdir -p ./private/bin
go build -o ./private/bin/capacity-gateway ./cmd/capacity-gateway
go build -o ./private/bin/capacity-provider ./cmd/capacity-provider
go build -o ./private/bin/capacity-ledger ./cmd/capacity-ledger
```

The `private/` directory is ignored by Git. Building these artifacts does not
initialize state or start a service.

For stock Garm v0.2.2, use a clean disposable checkout at
`fdb779af3b7e467cb71c6a77be2187e41bdfcef8`. Run the following regression
checks against unmodified upstream code.

```sh
integration/garm-v0.2.1/stock-source-regressions.sh "$DISPOSABLE_STOCK_CHECKOUT"
```

The separate experimental v0.2.1 [provider protocol qualification](docs/protocol-qualification.md) downloads exact public source into a **new disposable directory**, applies our patch, tests upstream demand paths and exercises the compiled provider against the actual gateway and disposable mTLS API fixtures:

```sh
integration/garm-v0.2.1/test.sh /tmp/garm-capacity-qualification-new
```

This additional gate needs Go 1.26.2+ to match upstream Garm. The standard Go suite deliberately skips it unless its explicit worktree is supplied. A unit-suite pass is not a pinned-integration pass.

The actual UI is in `web/`. Use supported Node.js 22.12+ or newer:

```sh
cd web
npm ci
npm run typecheck
npm test
npm run build
npm run test:ui
```

Before `npm run test:ui`, install Playwright Chromium using its official installer or set `CHROMIUM_PATH` to an existing Chromium executable. Browser tests use a disposable real TLS Go admin handler and SQLite ledger, not a production mock mode. See [UI setup and test-only certificate trust](docs/admin-ui.md). Serve built assets through the separate configured admin listener. Its read credential stays in memory and clears on disconnect; never put secrets in build variables.

The original JSON simulation remains for isolated experimentation:

```sh
go run ./cmd/capacity-sim -ledger /tmp/demo.ledger.json -key request-1 -pool example/app -host host-a
```

It never contacts Garm or Incus and is not the live enforcement store.

## Safety is more than a pool maximum

CPU is integer millicores and RAM is MiB. Budgets bound **declared allocations**, not actual utilization or shared-vCPU performance. Subtract host/system headroom; enforce Incus limits and job isolation separately.

Every physical provisioning path must pass the same authoritative ledger. Alternate credentials, other projects, queued work from an old writer and untracked host workloads can invalidate that boundary. A later mode change is not a remote fence for an already committed in-flight claim.

Creating, idle, running, failed, unknown and deleting resources stay charged. A timeout, missing list row, restart or provider failure does not prove safe release. [Never-dispatched cancellation](docs/undispatched-cancellation.md) requires an exact fresh creating reservation, no dispatch intent or linked resource, and a permanent no-recreate identity tombstone. Every dispatched or uncertain create remains charged.

**Paused is not drained.** Existing idle runners can still receive jobs. Physical retirement needs an assignment/job-safety fence, verified deletion and authoritative recovery. These paths remain blocked rather than hidden behind unsafe controls. See [job-safe retirement](docs/job-safe-retirement.md).

Runtime startup never creates or adopts missing state. Use [NEW-only initialization with independently protected lineage](docs/runtime-ledger-lineage.md). Supported archives/restores cannot be activated by this service.

Do not copy only an open WAL database file. Use the [consistent backup procedure](docs/backup-restore.md), fence old writers before historical restore, recover post-backup history and collect new complete authoritative inventory before scheduling.

## Qualification and recovery

The [integration record](docs/product-integration-919.md) lists retained
regressions and the evidence still required. Use the [operator runbook](deploy/guarded-dir/OPERATOR_RUNBOOK.md)
for installation on separately authorized disposable hosts, rollback and
retirement. Verify the exact commit, binaries, site approvals, storage
backend and independent custody evidence before enabling any route.

No live controller deployment is claimed. Tests must never access live runner infrastructure or commit credentials, private host addresses or user-specific configuration.

Local operator backup/restore: build `./cmd/capacity-ledger` and follow the
[fail-closed recovery procedure](docs/backup-restore.md). It produces new private,
WAL-consistent, admission-blocked artifacts only. Use `assess-recovery` for offline charge review. Resume only on the original canonical state under the documented writer fence and fresh inventory procedure.

Optional [Incus onboarding preflight](docs/incus-onboarding-preflight.md) performs
an authenticated, audited read against operator-allowlisted transport references.
It is not server registration, activation or physical-capacity qualification.

## License

The project's original material, including existing source in this tree, is
licensed under [Apache 2.0](LICENSE), subject to existing file notices and
[third-party exceptions and attribution](THIRD_PARTY_NOTICES.md). In particular,
the Mozilla/curl CA bundle remains MPL 2.0. See [NOTICE](NOTICE) for upstream
Garm and Incus attribution. No ownership of upstream work or relicensing of
third-party material is claimed.
