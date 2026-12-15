// Run against the disposable e2e/server only. Synthetic browser reads, no mutations.
import { chromium } from "@playwright/test";
import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
const shared=process.argv.includes("--shared")
const key = (await readFile(process.env.GARM_E2E_SPKI_FILE||".admin-test-spki", "utf8")).trim();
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
  const hosts = ["alpine", "birch"].map((id, i) => ({
    id,
    detected: size(5),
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

  const repos = ["atlas", "beacon", "studio", "relay"].map((name, i) => ({
    id: String(i + 101),
    owner_id: "81",
    owner: "example",
    name,
  }));
  const pools = repos.map((r, i) => ({
    id: r.name + "-linux",
    budget: size(4),
    allocated: size([2, 2, 1, 0][i]),
    hosts: [hosts[i % 2].id],
  }));
  hosts[1].runner_disk_health = [
    {
      storage_pool: "jobs",
      state: "current",
      observed_at: at,
      expires_at: new Date(Date.now() + 110000).toISOString(),
      total_bytes: "1000000000",
      available_bytes: "510000000",
      total_inodes: "10000",
      available_inodes: "300",
    },
  ];
  const overview = {
    incidents: shared ? undefined : JSON.parse(
      await readFile(process.env.FLEET_TEST_REPORT + "/report.json", "utf8"),
    ),
    fleet_summary: {
      policy_repositories: 4,
      scaling_groups: 1,
      recent_waits: [
        {
          job_id: "301",
          workflow_id: "20",
          repository_id: "101",
          host: "alpine",
          pool: "atlas-linux",
          operation_id: "demo-wait",
          request_key: "demo",
          reason: "host_cpu",
          observed_at: at,
        },
      ],
    },
    mode: "experimental-ledger",
    management_enabled: shared,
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
  if(shared){
    hosts[0].fair_use={mode:"enforce",accounting:"executing",heavy_cpu_millis:3000,heavy_max:2,instant_bp:10000,preferred_bp:8000,burst_seconds:60,windows:[{minutes:180,limit_bp:5000}],warning_bp:8500,reserve_bp:500}
    hosts[0].fair_status={runtime:{dir_slices:[{name:"garmdira.slice",weight:2,pools:["example-a"]},{name:"garmdirb.slice",weight:1,pools:["example-b"]}],shares_millis:[1200,300],floor_millis:120,usage_millis:[1100,200],prior_millis:[1100,400],applied_millis:1500,ceiling_millis:3500,managed_millis:1300,other_millis:320,throttled_us:280000,at_ms:Date.now(),reason:"Synthetic runner boundary"},breakdown:{executing_bp:4050,system_bp:202,iowait_bp:26,steal_bp:0},held:false,warning:true,reason:"Approaching CPU allowance",observed_ms:Date.now(),windows:[{minutes:180,limit_bp:5000,average_bp:4520,remaining_seconds:518.4}]}
  }
  const summary = {
    hosts,
    broker_policy_revision: 4,
    policy_revision: overview.policy_revision,
    profiles: [
      { name: "medium", ...size(1) },
      { name: "heavy", ...size(1), cpu_millis: 4000, ram_mib: 8192 },
    ],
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
        charged: size(5),
        controller_max_runners: 8,
        live_allocated_runners: 5,
      },
    ],
    repositories: repos.map((r, i) => ({
      charge_attribution: "verified",
      repository_id: r.id,
      owner: r.owner,
      name: r.name,
      controller_weight: i + 1,
      controller_max_runners: 4,
      live_allocated_runners: [2, 2, 1, 0][i],
      pools: [
        {
          pool_id: pools[i].id,
          controller_max_runners: 4,
          controller_warm_idle: 0,
          live_allocated_runners: [2, 2, 1, 0][i],
          size_profile: i === 3 ? "heavy" : "medium",
          size_profile_sequence: 1,
          size_profile_resources:
            i === 3 ? { ...size(1), cpu_millis: 4000, ram_mib: 8192 } : size(1),
          ledger_budget: size(4),
          ledger_charged: size([2, 2, 1, 0][i]),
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
      repository_id: repos[i % 4].id,
      workflow_id: String(20 + (i % 4)),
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
  for (const i of [0, 1]) {
    const a = timing.attempts[i],
      j = a.jobs[0];
    a.status = j.status = i ? "running" : "queued";
    delete j.execution;
    delete j.conclusion;
    if (!i) {
      delete j.queue;
      j.waiting = span(383);
    }
  }
  const recorded_jobs = {
    expires_at: new Date(Date.parse(at) + 110000).toISOString(),
    jobs: timing.attempts
      .slice(2, 4)
      .map(({ jobs, status, ...attempt }, i) => ({
        ...attempt,
        job_id: jobs[0].id,
        runner_id: String(501 + i),
        server: hosts[i % 2].id,
        profile: "medium",
        revision: "1",
        started_at: new Date(
          Date.parse(at) - (115 + 20 * i) * 1000,
        ).toISOString(),
        completed_at: new Date(Date.parse(at) - 15000).toISOString(),
        conclusion: jobs[0].conclusion,
        execution: jobs[0].execution,
        create_to_start_claim: span(7 + i),
        placement_to_create: span(2),
        bootstrap_claim_to_receipt: span(3),
        start_to_assignment_record: span(11),
        completion_record_to_release: span(7),
        stop_to_release: span(4),
        placement_to_release: span(129 + 21 * i),
        allocated_millicpu: "2000",
        allocated_ram_mib: "4096",
        allocated_disk_mib: "16384",
      })),
  };
  await page.route("**/admin/api/v1/**", (route) => {
    const path = new URL(route.request().url()).pathname.split("/").at(-1);
    assert.equal(route.request().method(), "GET");
    if (route.request().url().includes("/server-observations/")) {
      return route.fulfill({
        json: Array.from({ length: 6 }, (_, i) => {
          const time = Date.now() - (60 - 10 * i) * 1000;
          const hot = route.request().url().includes("birch");
          return {
            sampled_at: new Date(time).toISOString(),
            os: {
              observed_unix_ms: time,
              cpu_nonidle_bp: (hot ? 8800 : 3500) + i * 110,
              ram_kib: 12000000,
              available_ram_kib: hot ? 850000 : 6900000,
              root_kib: 90000000,
              available_root_kib: 45000000,
            },
          };
        }),
      });
    }
    const json =
      {
        overview,
        "scaling-summary": summary,
        "fleet-scopes": {
          generation: 3,
          revision: 4,
          scopes: repos.map((r, i) => ({
            host: hosts[i % 2].id,
            group_id: "shared",
            repository_id: r.id,
            pool_id: pools[i].id,
            size_profile: i === 3 ? "heavy" : "medium",
            host_mode: hosts[i % 2].mode,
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
        "ci-health": {
          state: "observed",
          observed_at: at,
          timing,
          ...(before ? {} : { coverage: "observed_subset", recorded_jobs }),
        },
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
        "../docs/daily-review/" +
        (before ? "before-" : "after-") +
        name +
        ".png",
    });
  }
  const url = process.env.GCC_LOCAL_URL||"https://127.0.0.1:4173";
  assert.match(url,/^https:\/\/127\.0\.0\.1:\d+$/);
  await page.goto(url);
  await page.getByLabel("Admin read token").fill("a".repeat(64));
  const click = (name) =>
    page.getByRole("button", { name, exact: true }).click();
  await click("Connect read-only");
  await page.locator("#overview").waitFor();
  if(shared){
    page.setDefaultTimeout(45000)
    const output="../docs/strategy-review/"
    await click("Load timing snapshot")
    await click("Read server metrics")
    await click("Load scaling summary")
    await page.locator("#daily .job-list strong").first().waitFor()
    await page.getByText(/93.5%/).first().waitFor()
    await page.locator("#daily").getByText(/Approaching CPU allowance/).first().waitFor({state:"attached"})
    await page.locator("#daily").evaluate(el=>window.scrollTo(0,el.getBoundingClientRect().top+scrollY-18))
    await page.waitForTimeout(700)
    await page.screenshot({path:output+"runtime-desktop.png"})
    await page.setViewportSize({width:900,height:1150})
    const control=page.locator("#management form select").first()
    await control.evaluate(el=>{for(let n=el;n;n=n.parentElement)if(n.tagName==="DETAILS")n.open=true})
    await control.selectOption("host_fair_use")
    await page.getByLabel("Windows · minutes=percent").fill("15=80, 180=50")
    await page.locator("#management input[name=reason]").fill("Review sustained capacity")
    await page.locator("#management").getByText(/Runner quota readback/).first().evaluate(el=>el.scrollIntoView())
    await page.getByText(/2 commissioned DIR slices/).first().click()
    await page.getByText(/garmdira.slice · 1200 mCPU/).first().waitFor()
    await page.screenshot({path:output+"runtime-tablet.png"})
    await control.locator("xpath=ancestor::form").getByText("Review change").click()
    await page.getByText(/Proposed · .*90 full-host minutes/).waitFor()
    await page.getByText("Try a sustained workload",{exact:true}).click()
    await page.getByLabel("Online host CPU",{exact:true}).fill("12000")
    await page.getByLabel("Background and existing workload CPU").fill("1000")
    await page.getByText(/4699 mCPU remain/).waitFor()
    await page.getByText("Try a sustained workload",{exact:true}).evaluate(el=>el.scrollIntoView())
    await page.screenshot({path:output+"sustained-tablet.png"})
    assert.deepEqual(errors,[])
    console.log("Shared CPU preview passed")
  }else{
  await shot("overview");
  await click("Load repository catalog");
  await page.locator("#github-repository-candidate").waitFor();
  await shot("repositories", "github-repository-catalog");
  if (!before) {
    await page
      .locator("#github-repository-catalog input[type=checkbox]")
      .nth(0)
      .check();
    await page
      .locator("#github-repository-catalog input[type=checkbox]")
      .nth(1)
      .check();
    await click("Check and add selected (2)");
    await page.getByText("Onboarding checklist (2)", { exact: true }).waitFor();
  }
  const open = () =>
    page.getByText("Save or resume onboarding", { exact: true }).click();
  await open();
  await click("Save local checklist");
  await page.getByText(/Saved this selection/).waitFor();
  await page.reload();
  await page.getByLabel("Admin read token").fill("a".repeat(64));
  await click("Connect read-only");
  await open();
  await click("Resume saved checklist");
  await page.getByText(/2 unchanged/).waitFor();
  await click("Check and add selected (2)");
  await page.getByText("Onboarding checklist (2)", { exact: true }).waitFor();
  await shot("resumed", "github-repository-catalog");
  await click("Load timing snapshot");
  await page.locator("#daily .job-list strong").first().waitFor();
  await click("Load scaling summary");
  await page.locator(".scaling-summary-body").waitFor();
  await click("Read server metrics");
  await page.getByText(/93.5%/).first().waitFor();
  await shot("activity", "daily");
  await page
    .getByText("Filter and save current routes", { exact: true })
    .click();
  await page.getByLabel("Route group").selectOption("shared");
  await page.getByLabel("Route alias").fill("Build team");
  await click("Save route view");
  await click("Show all repositories");
  await click("Review Build team");
  await page.getByText("Applied to current routes only.").waitFor();
  await click("Clear saved routes");
  await page
    .getByText("Filter and save current routes", { exact: true })
    .click();
  await page.locator("#incidents summary").click();
  await shot("incidents", "daily");
  await page.locator("#phases summary").first().click();
  await shot("phases", "phases");
  await page.locator("#expenses summary").first().click();
  await page.getByLabel("Cost host").selectOption("alpine");
  await page.getByLabel("Monthly amount").fill("350");
  await page.getByLabel("Continuous slots").fill("4");
  await page.getByText(/Unallocated or unobserved/).waitFor();
  await shot("cost", "expenses");
  await page.setViewportSize({ width: 390, height: 844 });
  await shot("mobile", "daily");
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  );
  await page.setViewportSize({ width: 1440, height: 980 });
  await page.getByText("Check a pool across consoles", { exact: true }).click();
  await page.getByLabel("Site reference").fill("example-digital");
  await page
    .locator("#continuity")
    .getByLabel("Source pool")
    .selectOption("atlas-linux");
  await click("Prepare reference");
  const fingerprint = await page
    .locator("#continuity code")
    .first()
    .innerText();
  assert.match(fingerprint, /^[a-f0-9]{64}$/);
  await page.getByLabel("Reference to verify").fill(fingerprint);
  await page.getByLabel("Site reference").fill("unrelated");
  await click("Check this console");
  await page.getByText(/Site, mapping, profile or readback changed/).waitFor();
  await page
    .getByText("Maintenance and repository removal preview", { exact: true })
    .click();
  await page.getByLabel("Repository to remove").selectOption("101");
  const plan = page.locator("#daily .private-plan");
  await plan.locator("summary").click();
  await plan.locator("input").fill("isolated fixture only");
  await plan.getByText("Save private plan").click();
  await plan.getByText(/Encrypted on this browser/).waitFor();
  await page.getByLabel("Repository to remove").selectOption("");
  await plan.locator("input").fill("isolated fixture only");
  await plan.getByText("Resume private plan").click();
  await plan.getByText(/Prior selection from/).waitFor();
  assert.equal(
    await page.getByLabel("Repository to remove").inputValue(),
    "101",
  );
  await shot("withdrawal", "withdrawal");
  assert.deepEqual(errors, []);
  }
} finally {
  await browser.close();
}
