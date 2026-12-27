# Local operator walkthrough

This is a synthetic two-server example. The GitHub App lists four fictional repositories. They share one group and use medium and heavy profiles. Ten jobs finished, one is running and one has a recorded refusal. The server with inode pressure also has a CPU and memory warning. Writer history and current UI reads have different timestamps. Earlier stale readings can still be awaiting the next background poll.

| Step | Evidence |
| --- | --- |
| Connect and read inventory | [Overview](after-overview.png) and [catalog](after-repositories.png) |
| Save two repositories, reload and repeat access checks | [Recovered checklist](after-resumed.png) |
| Read jobs, saved capacity and server metrics | [Daily view](after-activity.png) |
| Review the journal generated without a browser | [Desktop](after-incidents.png) and [phone](after-mobile.png) |
| Compare historical observations and an illustrative monthly amount | [Job phases](after-phases.png) and [cost](after-cost.png) |
| Reject a mismatched pool reference and restore the intended removal selection | [Withdrawal](after-withdrawal.png) |

The [browser script](../../web/e2e/daily-walkthrough.mjs) runs against the disposable TLS server in web/e2e/server. It intercepts reads with synthetic data, rejects non-GET API requests and uses the test server's public key pin. The journal is produced by the [Go fixture](../../internal/adminview/incidents_test.go), then read from a local file. This is separate from the writer HTTP and restart checks. No physical host or live workflow is exercised.

To reproduce with the pinned toolchain, web dependencies and Playwright Chromium available, run from the repository root in an isolated checkout. Leave the server running while executing the second block in another shell.

```sh
cd web
npm run build
go run ./e2e/server
```

```sh
export FLEET_TEST_REPORT="$(mktemp -d)"
go test -count=1 ./internal/adminview -run '^TestIncidentJournalWithoutBrowser$'
cd web
node e2e/daily-walkthrough.mjs
```

Use a private scratch directory with free space and inodes. Set CHROMIUM_PATH when using a locally supplied Playwright browser. Stop only the disposable test server when done.

## Integrated review

| Review | Synthetic evidence |
| --- | --- |
| Daily triage | [Desktop](integrated-overview-1440.png) and [phone](integrated-overview-390.png) |
| Planner and retained history | [Five projects](integrated-archive-1440.png) and [tablet candidate review](integrated-ranking-820.png) |
| Sizing, server withdrawal and cost | [Phone holdout](integrated-sizing-390.png) and [planning](integrated-planning-1440.png) |

Run the following in a disposable checkout with the web dependencies, Go, SQLite build prerequisites and Chromium available.

```sh
cd web
GARM_E2E_OBSERVATIONS=synthetic DAILY_CAPTURE="$(mktemp -d)/review" npx playwright test observation-review.spec.js daily.spec.js fleet-management.spec.js --workers=1
```

The [archive fixture](../../web/e2e/server/observations.go) uses the broker and a reopened SQLite archive behind the TLS API. Birch supplies 4 CPU and 8 GiB, Atlas 12 CPU and 24 GiB. The [browser exercise](../../web/e2e/observation-review.spec.js) loads both pages, checks 12 observed jobs, selects a Koryun build, reviews a held-out fit, excludes Birch, models a copy and reconciles an illustrative 220-unit amount. Reconnecting reads the history again.

The [management exercise](../../web/e2e/fleet-management.spec.js) uses disposable enrollment and actual policy routes. The [daily screens](../../web/e2e/daily.spec.js) use intercepted synthetic feeds. Writer restart, failure, acknowledgement and recovery use separate [journal tests](../../internal/adminview/incidents_test.go). These fixtures do not constitute a single uninterrupted installed turnover run.
