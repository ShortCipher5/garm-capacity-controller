// Run against the disposable e2e/server only. Synthetic browser reads, no mutations.
import { chromium } from "@playwright/test";
import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
const key = (await readFile(".admin-test-spki", "utf8")).trim();
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_PATH,
  args: ["--ignore-certificate-errors-spki-list=" + key],
});
try {
  const page = await browser.newPage({
    viewport: { width: 1440, height: 980 },
  });
  page.setDefaultTimeout(20000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const at = new Date().toISOString();
  const size = (n) => ({
    cpu_millis: 2000 * n,
    ram_mib: 4096 * n,
    runners: n,
    disk_mib: 16384 * n,
  });
  const global = { id: "global", budget: size(12), allocated: size(5) };
  const hosts = ["alpine", "birch", "cedar"].map((id, i) => ({
    id,
    budget: size(4),
    allocated: size(3 - i),
    mode: i === 2 ? "draining" : "enabled",
    backend_binding_status: "bound_observation",
    observation_fresh: true,
    observed_at: at,
    observation_valid_until: new Date(Date.now() + 60000).toISOString(),
    last_observed_healthy: true,
    new_claims_paused: i === 2,
    runner_states: {
      active: 2 - i,
      held: i === 2 ? 1 : 0,
      idle: i < 2 ? 1 : 0,
      provisioning: 0,
      retiring: 0,
      reserved: 0,
      other: 0,
    },
  }));
  global.allocated = size(6);
  const repos = ["atlas", "beacon", "studio"].map((name, i) => ({
    id: String(i + 101),
    owner_id: "81",
    owner: "example",
    name,
  }));
  const pools = repos.map((r, i) => ({
    id: r.name + "-linux",
    budget: size(4),
    allocated: size(3 - i),
    hosts: [hosts[i].id],
  }));
  const overview = {
    fleet_summary: { policy_repositories: 3, scaling_groups: 1 },
    mode: "experimental-ledger",
    management_enabled: false,
    policy_revision: "a".repeat(64),
    experimental_provisioning_enabled: true,
    admission_ready: true,
    epoch: 7,
    immutable_execution_plans: 6,
    legacy_unplanned_reservations: 0,
    legacy_source_preparations: 0,
    observed_at: at,
    global,
    hosts,
    pools,
    states: {},
    events: [],
    ci_health_available: true,
    repository_catalog_available: true,
  };
  const summary = {
    hosts,
    broker_policy_revision: 4,
    policy_revision: overview.policy_revision,
    profiles: [{ name: "medium", ...size(1) }],
    upstream_garm_available: true,
    observed_at: at,
    upstream_observed_at: at,
    global,
    groups: [
      {
        id: "shared",
        name: "Build team",
        hosts: hosts.map((h) => h.id),
        pools: pools.map((p) => p.id),
        limit: size(8),
        charged: size(6),
        controller_max_runners: 8,
        live_allocated_runners: 6,
      },
    ],
    repositories: repos.map((r, i) => ({
      charge_attribution: "verified",
      repository_id: r.id,
      owner: r.owner,
      name: r.name,
      controller_weight: i + 1,
      controller_max_runners: 4,
      live_allocated_runners: 3 - i,
      pools: [
        {
          pool_id: pools[i].id,
          controller_max_runners: 4,
          controller_warm_idle: 0,
          live_allocated_runners: 3 - i,
          size_profile: "medium",
          size_profile_sequence: 1,
          ledger_budget: size(4),
          ledger_charged: size(3 - i),
          upstream_state: "observed",
          upstream_garm: {
            enabled: i !== 2,
            priority: 1,
            max_runners: 4,
            min_idle_runners: 0,
          },
          ...(i === 2 ? { placement_hold: "upstream_pool_disabled" } : {}),
        },
      ],
    })),
  };
  const span = (n) => ({
    basis: "observed_endpoints",
    nanoseconds: String(n * 1e9),
  });
  const timing = {
    attempts: Array.from({ length: 12 }, (_, i) => ({
      source: "demo",
      repository_id: repos[i % 3].id,
      workflow_id: String(20 + (i % 3)),
      run_id: String(i + 1),
      attempt: "1",
      status: "completed",
      observed_at: at,
      jobs: [
        {
          id: String(301 + i),
          status: "completed",
          steps: [],
          conclusion: i === 2 ? "failure" : i === 6 ? "cancelled" : "success",
          queue: span(10 + i),
          execution: span(60 + i * 20),
        },
      ],
    })),
  };
  const recorded_jobs={
    expires_at:new Date(Date.parse(at)+110000).toISOString(),
    jobs:timing.attempts.slice(0,2).map(({jobs,status,...attempt},i)=>({
      ...attempt,job_id:jobs[0].id,runner_id:String(501+i),server:hosts[i].id,profile:"medium",revision:"1",
      started_at:new Date(Date.parse(at)-(62+20*i)*1000).toISOString(),
      completed_at:new Date(Date.parse(at)-2000).toISOString(),
      conclusion:jobs[0].conclusion, execution:jobs[0].execution,create_to_start_claim:span(7+i),
      allocated_millicpu:"2000",allocated_ram_mib:"4096",allocated_disk_mib:"16384"
    }))
  }
  await page.route("**/admin/api/v1/**", (route) => {
    const path = new URL(route.request().url()).pathname.split("/").at(-1);
    assert.equal(route.request().method(), "GET");
    const json =
      {
        overview,
        "scaling-summary": summary,
        "fleet-scopes": {
          generation: 3,
          revision: 4,
          scopes: repos.map((r, i) => ({
            host: hosts[i].id,
            group_id: "shared",
            repository_id: r.id,
            pool_id: pools[i].id,
            size_profile: "medium",
            host_mode: hosts[i].mode,
            repository_limit: 4,
            pool_limit: 4,
            max_runners: 4,
            status: i === 2 ? "host_disabled" : "placements_enabled",
            activation_sequence: "13",
            host_binding_sequence: "10",
            owner_binding_sequence: "11",
            profile_sequence: "12",
            review_sha256: "c".repeat(64),
          })),
        },
        "ci-health": { state: "observed", observed_at: at, timing, ...(before?{}:{coverage:"observed_subset",recorded_jobs}) },
        "github-repository-catalog": {
          registration_available: false,
          repositories: repos,
        },
      }[path] ??
      (repos.some((r) => r.id === path)
        ? {
            registration_available: false,
            repository: repos.find((r) => r.id === path),
            disabled: false,
            archived: false,
          }
        : null);
    return json ? route.fulfill({ json }) : route.fulfill({ status: 404 });
  });
  const before = process.argv.includes("--before");
  async function shot(name, id) {
    await page.evaluate((id) => {
      if (id) {
        location.hash = id;
        document.getElementById(id).scrollIntoView();
      } else window.scrollTo(0, 0);
    }, id);
    await page.waitForTimeout(550);
    await page.screenshot({
      path:
        "../docs/operator-evidence/" +
        (before ? "before-" : "after-") +
        name +
        ".png",
    });
  }
  await page.goto("https://127.0.0.1:4173");
  await page.getByLabel("Admin read token").fill("a".repeat(64));
  const click = (name) =>
    page.getByRole("button", { name, exact: true }).click();
  await click("Connect read-only");
  await page.locator("#overview").waitFor();
  await shot("overview");
  await click("Load repository catalog");
  await page.locator("#github-repository-candidate").waitFor();
  await shot("repositories", "github-repository-catalog");
  if (!before) {
    await page.locator("#github-repository-catalog input[type=checkbox]").nth(0).check();
    await page.locator("#github-repository-catalog input[type=checkbox]").nth(1).check();
    await click("Check and add selected (2)");
    await page.getByText("Onboarding checklist (2)", { exact: true }).waitFor();
  }
  await click("Load timing snapshot");
  await page.locator(".ci-health-timing").waitFor();
  await shot("jobs", "ci-health");
  if (!before) {
    await click("Check saved capacity");
    await page.locator(".scaling-summary-body").waitFor();
    await shot("readiness", "commissioning");
    const search=page.getByLabel("Filter commissioning records")
    await search.fill("no such record")
    await page.getByText(/No matching records/).waitFor()
    await search.fill("")
    await page.locator(".op-fit summary").click();
    const inputs = page.locator(".op-fit select");
    await inputs.nth(0).selectOption("medium");
    await inputs.nth(1).selectOption("alpine");
    await inputs.nth(2).selectOption("shared");
    assert.match(
      await page.locator(".op-fit").innerText(),
      /Theoretical maximum 4 .*Remaining after charges 1/,
    );
    await shot("preview", "commissioning");
    await shot("analytics", "analytics");
    await page.locator("section[aria-label='Workload comparison'] select").first().selectOption("repository");
    const waiting = page.waitForEvent("download");
    await click("Export filtered jobs (JSON)");
    const file = await waiting;
    const exported = JSON.parse(await readFile(await file.path(), "utf8"));
    assert.equal(exported.jobs.length, 12);
    assert.equal(exported.jobs.filter(j=>j.create_to_start_claim_ns).length,2);
    assert.equal(exported.jobs.find(j=>j.job_id==="301").create_to_start_claim_ns,"7000000000");
    assert.equal(
      exported.jobs.filter((r) => r.conclusion === "cancelled").length,
      1,
    );
    await click("Disconnect");
    overview.fleet_console = {};
    overview.fleet_policy_generation = 3;
    overview.repository_catalog_available = false;
    await page.getByLabel("Admin read token").fill("a".repeat(64));
    await click("Connect read-only");
    await click("Check saved capacity");
    await click("Load commissioned pools");
    await page.getByText(/3 routes at last read/).waitFor();
    await shot("activation", "commissioning");
    await page.setViewportSize({ width: 390, height: 844 });
    await shot("mobile", "overview");
    assert.ok(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
  }
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
