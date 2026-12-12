import {expect} from "@playwright/test";
import {test} from "./fixtures.js";

const token = "a".repeat(64);
const overviewRoute = "**/admin/api/v1/overview";
const timingRoute = "**/admin/api/v1/ci-health";
const resources = {cpu_millis: 0, ram_mib: 0, runners: 0};
const overview = {
  mode: "experimental-ledger", management_enabled: false, policy_revision: "a".repeat(64),
  experimental_provisioning_enabled: false, admission_ready: false, epoch: 0,
  immutable_execution_plans: 0, legacy_unplanned_reservations: 0, legacy_source_preparations: 0,
  observed_at: "2026-01-01T00:00:00Z", global: {budget: resources, allocated: resources},
  hosts: [], pools: [], states: {}, events: [],
};

async function login(page) {
  await page.getByLabel("Admin read token").fill(token);
  await page.getByRole("button", {name: "Connect read-only", exact: true}).click();
  await expect(page.getByRole("heading", {name: "Allocation overview"})).toBeVisible();
}
function timing(at) {
  return {state: "observed", observed_at: at, timing: {attempts: [{
    source: "fixture", repository_id: "9007199254740993", workflow_id: "7",
    run_id: "9007199254740995", attempt: "2", observed_at: at, status: "unknown", jobs: [
      {id: "9007199254740997", status: "queued", steps: []},
      {id: "9007199254740998", status: "completed", steps: [
        {number: "7", status: "completed", execution: {basis: "observed_endpoints", nanoseconds: "2000000000"}},
      ]},
    ],
  }]}};
}

test("only attached-source marker enables the on-demand view, then loss of read authorization disconnects", async ({page}) => {
  let available = false, calls = 0, status = 200;
  await page.route(overviewRoute, (route) =>
    route.fulfill({json: {...overview, ...(available ? {ci_health_available: true} : {})}}));
  await page.route(timingRoute, (route) => {
    calls++;
    expect(route.request().method()).toBe("GET");
    expect(route.request().headers().authorization).toBe("Bearer " + token);
    if (status === 401) return route.fulfill({status});
    return route.fulfill({json: timing(new Date().toISOString())});
  });

  await page.goto("/");
  const nav = page.getByRole("link", {name: "CI Health", exact: true});
  const panel = page.getByRole("region", {name: "CI Health", exact: true});
  await expect(nav).toHaveCount(0);
  await login(page);
  await expect(nav).toHaveCount(0);
  expect(calls).toBe(0);

  available = true;
  await page.getByRole("button", {name: "Refresh snapshot", exact: true}).click();
  await expect(nav).toBeVisible();
  expect(calls).toBe(0);
  await nav.click();
  await panel.getByRole("button", {name: "Load timing snapshot"}).click();
  await expect(panel).toContainText("9007199254740995");
  const queued = panel.getByRole("table", {name: "Queued jobs (1 observed)"});
  await expect(queued).toContainText("9007199254740997");
  await expect(queued).toContainText("Unknown");
  const jobButton = queued.getByRole("button", {name: /^View job 9007199254740997, run 9007199254740995, attempt 2,/});
  const focusJob = page.locator(`[id="${await jobButton.getAttribute("aria-controls")}"]`);
  await expect(focusJob).toBeHidden(); // unknown attempt starts collapsed
  await jobButton.press("Enter");
  await expect(focusJob).toBeFocused();
  await expect(focusJob).toContainText("Job 9007199254740997");
  expect(calls).toBe(1);
  const longest = panel.getByRole("table", {name: "Longest measured steps in this snapshot"});
  await expect(longest).toContainText("Job 9007199254740998, step 7");
  await expect(longest).toContainText("2 s");
  const stepButton = longest.getByRole("button", {name: /^View step 7, job 9007199254740998,/});
  const focusTarget = page.locator(`[id="${await stepButton.getAttribute("aria-controls")}"]`);
  await stepButton.press("Enter");
  await expect(focusTarget).toBeFocused();
  expect(calls).toBe(1);

  status = 401;
  await panel.getByRole("button", {name: "Refresh timing snapshot"}).click();
  await expect(page.getByRole("heading", {name: "Connect to your ledger"})).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("Read authorization ended");
  await expect(nav).toHaveCount(0);
  await expect(queued).toHaveCount(0);
  await expect(longest).toHaveCount(0);
  await expect(focusTarget).toHaveCount(0);
  await expect(focusJob).toHaveCount(0);
  await expect(page.getByText("9007199254740995", {exact: true})).toHaveCount(0);
  expect(calls).toBe(2);
});

test("withdrawing marker fences an in-flight response; accepted view expires despite wall rollback", async ({page}) => {
  const now = new Date();
  await page.clock.install({time: now});
  let available = true, calls = 0, release, seen;
  const firstRead = new Promise((resolve) => { seen = resolve; });
  const gate = new Promise((resolve) => { release = resolve; });
  await page.route(overviewRoute, (route) =>
    route.fulfill({json: {...overview, ...(available ? {ci_health_available: true} : {})}}));
  await page.route(timingRoute, async (route) => {
    calls++;
    if (calls === 1) {
      seen();
      await gate;
    }
    await route.fulfill({json: timing(new Date(now.getTime() - 30_000).toISOString())}).catch(() => {});
  });
  await page.goto("/");
  await login(page);
  const panel = page.getByRole("region", {name: "CI Health", exact: true});
  await panel.getByRole("button", {name: "Load timing snapshot"}).click();
  await firstRead;
  available = false;
  await page.getByRole("button", {name: "Refresh snapshot", exact: true}).click();
  await expect(panel).toHaveCount(0);
  release();
  await expect(page.getByText("9007199254740995", {exact: true})).toHaveCount(0);

  available = true;
  await page.getByRole("button", {name: "Refresh snapshot", exact: true}).click();
  await panel.getByRole("button", {name: "Load timing snapshot"}).click();
  await expect(panel).toContainText("9007199254740995");
  const drill = panel.getByRole("button", {name: /^View step 7, job 9007199254740998,/});
  const focusedStep = page.locator(`[id="${await drill.getAttribute("aria-controls")}"]`);
  await drill.click();
  await expect(focusedStep).toBeFocused();
  // Advance monotonic time, then move the wall clock back without moving the
  // monotonic deadline. The (later) wall-only deadline must not keep rows alive.
  await page.clock.fastForward(60_000);
  await page.clock.setSystemTime(new Date(now.getTime() + 15_000));
  await page.clock.fastForward(31_000);
  await expect(panel).toContainText("The snapshot expired");
  await expect(panel).not.toContainText("9007199254740995");
  await expect(focusedStep).toHaveCount(0);
  expect(calls).toBe(2); // Expiry did not fetch or reschedule a read.

  await page.getByRole("button", {name: "Disconnect", exact: true}).click();
  await expect(panel).toHaveCount(0);
});

test("View step opens only the exact attempt and job, then resets with a replacement", async ({page}) => {
  let reads = 0;
  const observedAt = new Date().toISOString();
  await page.route(overviewRoute, (route) =>
    route.fulfill({json: {...overview, ci_health_available: true}}));
  await page.route(timingRoute, (route) => {
    reads++;
    const snapshot = timing(observedAt);
    const [retry] = snapshot.timing.attempts;
    const sibling = {...retry.jobs[1], id: "9007199254740999"};
    retry.jobs.push(sibling);
    snapshot.timing.attempts.unshift({...retry, attempt: "1", status: "completed", jobs: [
      {...sibling, id: "9007199254741000"},
    ]});
    return route.fulfill({json: snapshot});
  });
  await page.goto("/");
  await login(page);
  const panel = page.getByRole("region", {name: "CI Health", exact: true});
  await panel.getByRole("button", {name: "Load timing snapshot"}).click();
  const table = panel.getByRole("table", {name: "Longest measured steps in this snapshot"});
  const chosen = table.getByRole("button", {name: /^View step 7, job 9007199254740998, run 9007199254740995, attempt 2,/});
  const sibling = table.getByRole("button", {name: /^View step 7, job 9007199254740999, run 9007199254740995, attempt 2,/});
  const original = table.getByRole("button", {name: /^View step 7, job 9007199254741000, run 9007199254740995, attempt 1,/});
  const target = async (button) => page.locator(`[id="${await button.getAttribute("aria-controls")}"]`);
  const stateOf = (row) => row.evaluate((el) => ({
    attempt: el.closest("details[data-ci-attempt]").open,
    job: el.closest("details[data-ci-job-steps]").open,
  }));
  const firstChosen = await target(chosen);
  const firstSibling = await target(sibling);
  const oldButton = await chosen.elementHandle();
  const url = page.url();
  expect(await stateOf(firstChosen)).toEqual({attempt: false, job: false});
  await chosen.press("Enter");
  await expect(firstChosen).toBeFocused();
  await expect(firstChosen.getByRole("rowheader", {name: "Step 7"})).toBeVisible();
  expect(await stateOf(firstChosen)).toEqual({attempt: true, job: true});
  expect(await stateOf(firstSibling)).toEqual({attempt: true, job: false});
  expect(await stateOf(await target(original))).toEqual({attempt: false, job: false});
  expect(page.url()).toBe(url);
  expect(reads).toBe(1);

  // A script click at the refresh control doesn't itself move keyboard focus;
  // the replaced snapshot must discard the old row and its disclosure state.
  await panel.getByRole("button", {name: "Refresh timing snapshot"}).evaluate((el) => el.click());
  await expect(firstChosen).toHaveCount(0);
  const replacement = await target(chosen);
  expect(await stateOf(replacement)).toEqual({attempt: false, job: false});
  await expect(replacement).not.toBeFocused();
  await oldButton.evaluate((el) => el.click());
  expect(await stateOf(replacement)).toEqual({attempt: false, job: false});
  expect(reads).toBe(2);

  await chosen.press("Enter");
  await expect(replacement).toBeFocused();
  await page.getByRole("button", {name: "Disconnect", exact: true}).click();
  await expect(replacement).toHaveCount(0);
  expect(reads).toBe(2);
});

test("owner usage and history expire independently without polling or losing fresh timing", async ({page}) => {
  const now = new Date();
  await page.clock.install({time: now});
  const at = now.getTime() - 20_000;
  const iso = (ms) => new Date(ms).toISOString();
  const week = 7 * 24 * 60 * 60 * 1000;
  let calls = 0;
  await page.route(overviewRoute, (route) =>
    route.fulfill({json: {...overview, ci_health_available: true}}));
  await page.route(timingRoute, (route) => {
    calls++;
    expect(route.request().headers()["x-garm-ci-usage"]).toBe("leased-v1");
    const snapshot = timing(iso(at));
    snapshot.usage_expires_at = iso(at + 35_000);
    const attempt = snapshot.timing.attempts[0];
    attempt.status = "running";
    attempt.jobs[1].conclusion = "failure";
    attempt.jobs[1].resource_usage = {state: "partial", as_of: iso(at), measured: {samples: 2, window_ns: "2000000000",
      disk: {state: "verified", version: "disk-measured/v2", read: {bytes: "0", covered_ns: "2000000000", complete: true}}}};
    attempt.jobs[1].steps[0].conclusion = "success";
    snapshot.coverage = "observed_subset";
    const {source, repository_id, workflow_id} = attempt;
    const metric = (outcome) => ({observed: outcome ? 1 : 0, success: Number(outcome === "success"),
      failure: Number(outcome === "failure"), other: 0, active: Number(outcome === "active"), unknown: 0});
    const bucket = () => ({distinct_runs: 0, attempts: metric(), jobs: metric(), steps: metric()});
    snapshot.history = {coverage: "retained_subset", test_results: "unavailable", expires_at: iso(at + 60_000),
      workflows: [{source, repository_id, workflow_id,
        previous: {from: iso(at - 2 * week), to: iso(at - week), initial: bucket(), retries: bucket()},
        current: {from: iso(at - week), to: iso(at), initial: bucket(),
          retries: {distinct_runs: 1, attempts: metric("active"), jobs: {...metric("failure"), observed: 2, active: 1},
            steps: {...metric("success"), duration: {samples: 1, mean_ns: "2000000000", p95_ns: "2000000000"}}}},
      }],
    };
    return route.fulfill({json: snapshot});
  });
  await page.goto("/");
  await login(page);
  const panel = page.getByRole("region", {name: "CI Health", exact: true});
  await panel.getByRole("button", {name: "Load timing snapshot"}).click();
  const history = panel.getByRole("region", {name: "Retained workflow timing and results"});
  await expect(history).toContainText("Verified test reports are unavailable");
  await history.locator("summary").click();
  await expect(history.getByRole("row").filter({hasText: "Jobs (pooled)"}).filter({hasText: "1/1 (100.0%)"})).toBeVisible();
  expect(calls).toBe(1);
  const disk = panel.getByText("Disk read", {exact: true});
  await expect(disk).toBeVisible();
  await page.clock.fastForward(8_000);
  await page.clock.setSystemTime(now);
  await page.clock.fastForward(17_000);
  await expect(disk).toHaveCount(0);
  await expect(history).toBeVisible();
  await expect(panel.getByText("The resource usage display period has ended. Job timing remains available.")).toBeVisible();
  await page.clock.setSystemTime(now);
  await page.clock.fastForward(16_000);
  await expect(history).toHaveCount(0);
  await expect(panel.getByRole("heading", {name: "Longest measured steps in this snapshot"})).toBeVisible();
  expect(calls).toBe(1);
});

test("resolves the exact job only on click, and discards a late destination after refresh", async ({page}) => {
  const handle = "A".repeat(43);
  const href = "https://github.com/synthetic/private-fixture/actions/runs/9007199254740995/job/9007199254740997";
  let requests = 0, external = 0, hold = true, release, mark;
  const pending = new Promise(resolve => { mark = resolve; });
  const gate = new Promise(resolve => { release = resolve; });
  await page.route(overviewRoute, (route) => route.fulfill({json: {...overview, ci_health_available: true}}));
  await page.route(timingRoute, async (route) => {
    const supplied = route.request().headers()["x-garm-ci-job-handle"];
    const payload = timing(new Date().toISOString());
    if (!supplied) {
      payload.timing.attempts[0].jobs[0].job_link_handle = handle;
      return route.fulfill({json: payload});
    }
    requests++;
    expect(supplied).toBe(handle);
    expect(route.request().headers().authorization).toBe("Bearer " + token);
    expect(route.request().url()).not.toContain("?");
    if (hold) {
      mark();
      await gate;
    }
    return route.fulfill({json: {url: href, source: "fixture", repository_id: "9007199254740993", workflow_id: "7",
      run_id: "9007199254740995", attempt: "2", job_id: "9007199254740997"}}).catch(() => {});
  });
  await page.route("https://github.com/**", (route) => {
    external++;
    expect(route.request().url()).toBe(href);
    expect(route.request().headers().authorization).toBeUndefined();
    expect(route.request().headers().referer).toBeUndefined();
    return route.fulfill({contentType: "text/html", body: "<p>Synthetic GitHub destination</p>"});
  });
  await page.goto("/");
  await login(page);
  const panel = page.getByRole("region", {name: "CI Health", exact: true});
  await panel.getByRole("button", {name: "Load timing snapshot"}).click();
  const reveal = panel.getByRole("button", {name: /^View job 9007199254740997,/});
  await reveal.click();
  const open = panel.getByRole("button", {name: "Open exact job on GitHub"});
  await expect(open).toBeVisible();
  await expect(panel.locator('a[href^="https://github.com/"]')).toHaveCount(0);
  expect(requests).toBe(0);
  await open.click();
  await pending;
  await panel.getByRole("button", {name: "Refresh timing snapshot"}).click();
  await reveal.click();
  hold = false;
  release();
  await expect(open).toBeVisible();
  expect(external).toBe(0);
  expect(requests).toBe(1);
  await open.click();
  await expect(page.getByText("Synthetic GitHub destination")).toBeVisible();
  expect(requests).toBe(2);
  expect(external).toBe(1);
});

test("measured and legacy disk display independently; malformed usage preserves exact timing", async ({page}) => {
  const asOf = new Date();
  const at = asOf.toISOString();
  const peak = new Date(asOf.getTime() - 6000).toISOString();
  const version = "disk-measured/v2";
  const gauge = {sample_peak_bytes: "1048576", gauge_samples: 3, peak_at: peak, latest_sample_at: at};
  const split = {
    state: "verified", version,
    read: {bytes: "0", covered_ns: "6000000000", complete: true},
    write: {bytes: "2048", covered_ns: "4000000000", complete: false},
    used: gauge,
  };
  const legacy = {state: "verified", read_bytes: "50", write_bytes: "3", covered_ns: "2000000000"};
  let disk = legacy;
  let leased = true;
  let executionNs = "2000000000";
  await page.route(overviewRoute, (route) =>
    route.fulfill({json: {...overview, ci_health_available: true}}));
  await page.route(timingRoute, (route) => {
    const snapshot = timing(at);
    if (leased) snapshot.usage_expires_at = new Date(asOf.getTime() + 120_000).toISOString();
    const job = snapshot.timing.attempts[0].jobs[1];
    job.steps[0].execution.nanoseconds = executionNs;
    job.resource_usage = {
      state: "partial", as_of: at, measured: {samples: 3, window_ns: "6000000000", disk},
    };
    return route.fulfill({json: snapshot});
  });
  await page.goto("/");
  await login(page);
  const panel = page.getByRole("region", {name: "CI Health", exact: true});
  const openJob = () => panel.getByRole("button", {name: /^View step 7, job 9007199254740998,/}).click();
  const refresh = async (nextDisk) => {
    disk = nextDisk;
    const response = page.waitForResponse((res) => res.url().endsWith("/admin/api/v1/ci-health"));
    await panel.getByRole("button", {name: "Refresh timing snapshot"}).click();
    await response;
  };

  await panel.getByRole("button", {name: "Load timing snapshot"}).click();
  await openJob();
  await expect(panel.getByText("50 B over 33% of the job window (partial coverage)", {exact: true})).toBeVisible();
  await expect(panel.getByText("3 B (coverage not recorded for this counter)", {exact: true})).toBeVisible();

  await refresh(split);
  await openJob();
  await expect(panel.getByText("0 B over 100% of the job window", {exact: true})).toBeVisible();
  await expect(panel.getByText("2 KiB over 66% of the job window (partial coverage)", {exact: true})).toBeVisible();
  await expect(panel.getByText(`sampled peak 1 MiB across 3 gauge samples, peak reached ${peak}, last gauge sample ${at}`, {exact: false})).toBeVisible();
  await expect(panel).not.toContainText(/(?:^|\s)0% of the job window/);

  await refresh({state: "verified", version, used: gauge});
  await openJob();
  await expect(panel.getByText("Disk used", {exact: true})).toBeVisible();
  await expect(panel.getByText("Disk read", {exact: true})).toHaveCount(0);
  await expect(panel.getByText("Disk written", {exact: true})).toHaveCount(0);
  await expect(panel).not.toContainText("% of the job window");

  await refresh(legacy);
  await openJob();
  await expect(panel.getByText("3 B (coverage not recorded for this counter)", {exact: true})).toBeVisible();
  await expect(panel.getByText("Disk used", {exact: true})).toHaveCount(0);

  leased = false;
  await refresh(legacy);
  await openJob();
  await expect(panel.getByText("Disk written", {exact: true})).toHaveCount(0);
  await expect(panel.getByRole("heading", {name: "Longest measured steps in this snapshot"})).toBeVisible();
  leased = true;
  executionNs = "5000000000";
  await refresh({...split, read_bytes: "50"});
  const timingTable = panel.getByRole("table", {name: "Longest measured steps in this snapshot"});
  const row = timingTable.getByRole("row").filter({has: page.getByRole("rowheader", {name: "Job 9007199254740998, step 7", exact: true})});
  // This new duration proves the malformed attachment did not leave the previous snapshot onscreen.
  await expect(row.getByRole("cell", {name: "5 s", exact: true})).toBeVisible();
  const drill = row.getByRole("button", {name: "View step 7, job 9007199254740998, run 9007199254740995, attempt 2, workflow 7, repository 9007199254740993, source fixture", exact: true});
  const focusedStep = page.locator(`[id="${await drill.getAttribute("aria-controls")}"]`);
  await drill.click();
  await expect(focusedStep).toBeFocused();
  await expect(focusedStep.getByRole("rowheader", {name: "Step 7", exact: true})).toBeVisible();
  await expect(panel).not.toContainText("CI Health timing is unavailable");
  await expect(panel.getByText("Resource usage", {exact: true})).toHaveCount(0);
  await expect(panel.getByText(/^(Disk|Disk read|Disk written|Disk used)$/)).toHaveCount(0);
  await expect(panel).not.toContainText(/(?:50 B|2 KiB|sampled peak 1 MiB)/);
});

test("filters retained exact attempts across two repositories through the real authenticated history API", async ({page}) => {
  await page.goto("/");
  await login(page);
  const panel = page.getByRole("region", {name:"CI Health", exact:true});
  await panel.getByRole("button", {name:"Load timing snapshot"}).click();
  const history = panel.getByRole("region", {name:"Retained completed attempts"});
  const filters = panel.getByRole("group", {name:"Filter workflow history"});
  await expect(history.locator("details[data-ci-attempt]")).toHaveCount(2);
  const repo = filters.getByRole("combobox", {name:"Repository", exact:true});
  await repo.selectOption({index:1});
  await expect(history.locator("details[data-ci-attempt]")).toHaveCount(1);
  await history.locator("summary").first().click();
  await expect(history).toContainText("9007199254741013");
  await expect(history).toContainText("5 s");
  await expect(history).not.toContainText("9007199254741014");
  await filters.getByLabel("Observed through (UTC)").fill("2000-01-01");
  await expect(history).toContainText("No retained completed attempts match");
  await filters.getByRole("button", {name:"Clear filters"}).click();
  await expect(history.locator("details[data-ci-attempt]")).toHaveCount(2);
});

test("recorded original runner shows measured coverage and a sizing review for its own revision", async ({page}) => {
  const now = Date.now();
  const at = ms => new Date(now + ms).toISOString();
  const payload = timing(at(0));
  payload.coverage = "observed_subset";
  const a = payload.timing.attempts[0];
  payload.recorded_jobs = {expires_at:at(110000),jobs:[{
    source:a.source, repository_id:a.repository_id, workflow_id:a.workflow_id, run_id:a.run_id,
    attempt:a.attempt, job_id:a.jobs[1].id, runner_id:"9007199254741019", server:"east", profile:"build", revision:"17",
    started_at:at(-202000), completed_at:at(-2000), observed_at:at(-1000),
    execution:{basis:"observed_endpoints",nanoseconds:"200000000000"}, allocated_millicpu:"2000", allocated_ram_mib:"1024", allocated_disk_mib:"4096",
    first_sample_at:at(-201000),last_sample_at:at(-11000),
    measured_runner_allocation:{samples:8,window_ns:"200000000000",
      cpu:{covered_ns:"190000000000",complete:false,average_millicpu:"1800",peak_interval_millicpu:"1980"},
      ram:{covered_ns:"190000000000",complete:false,mean_bytes:"524288000",sample_peak_bytes:"536870912",gauge_samples:8},
      disk:{state:"unavailable",reason:"disk_not_independently_measured"}}}]};
  await page.route(overviewRoute,route=>route.fulfill({json:{...overview,ci_health_available:true}}));
  await page.route(timingRoute,route=>route.fulfill({json:payload}));
  await page.goto("/");
  await login(page);
  await page.getByRole("button",{name:"Load timing snapshot"}).click();
  await page.getByRole("combobox",{name:"Execution server", exact:true}).selectOption("east");
  const assignments=page.getByRole("region",{name:"Recorded runner assignments"});
  await expect(assignments).toContainText("9007199254741019");
  await assignments.getByText("CPU, memory and disk",{exact:true}).click();
  await expect(assignments).toContainText("average 1800 mCPU, interval peak 1980 mCPU over 95%");
  await expect(assignments).toContainText("time-weighted mean 500 MiB over 95%");
  await expect(assignments).toContainText("Disk usage is not independently measured for this job");
  await expect(assignments.getByText(/^Disk (read|written|used)$/)).toHaveCount(0);
  await expect(assignments).toContainText("Review the CPU limit for build revision 17");
  await expect(assignments).not.toContainText("Review the memory limit");
});

test("recorded original runner renders independently measured disk I/O and occupied volume", async ({page}) => {
  const now = Date.now();
  const at = ms => new Date(now + ms).toISOString();
  const payload = timing(at(0));
  payload.coverage = "observed_subset";
  const a = payload.timing.attempts[0];
  payload.recorded_jobs = {expires_at:at(110000),jobs:[{
    source:a.source, repository_id:a.repository_id, workflow_id:a.workflow_id, run_id:a.run_id,
    attempt:a.attempt, job_id:a.jobs[1].id, runner_id:"9007199254741021", server:"east", profile:"build", revision:"18",
    started_at:at(-202000), completed_at:at(-2000), observed_at:at(-1000),
    execution:{basis:"observed_endpoints",nanoseconds:"200000000000"}, allocated_millicpu:"2000", allocated_ram_mib:"1024", allocated_disk_mib:"4096",
    first_sample_at:at(-201000),last_sample_at:at(-11000),
    measured_runner_allocation:{samples:8,window_ns:"200000000000",
      cpu:{covered_ns:"190000000000",complete:false,average_millicpu:"1200",peak_interval_millicpu:"1800"},
      ram:{covered_ns:"190000000000",complete:false,mean_bytes:"524288000",sample_peak_bytes:"536870912",gauge_samples:8},
      disk:{state:"verified",version:"disk-measured/v2",
        read:{bytes:"0",covered_ns:"180000000000",complete:false},
        write:{bytes:"7340032",covered_ns:"190000000000",complete:false},
        used:{sample_peak_bytes:"2097152",gauge_samples:8,peak_at:at(-100000),latest_sample_at:at(-11000)}}}}]};
  await page.route(overviewRoute,route=>route.fulfill({json:{...overview,ci_health_available:true}}));
  await page.route(timingRoute,route=>route.fulfill({json:payload}));
  await page.goto("/");
  await login(page);
  await page.getByRole("button",{name:"Load timing snapshot"}).click();
  const assignments=page.getByRole("region",{name:"Recorded runner assignments"});
  await assignments.getByText("CPU, memory and disk",{exact:true}).click();
  await expect(assignments).toContainText("Disk read0 B over 90% of the job window (partial coverage)");
  await expect(assignments).toContainText("Disk written7 MiB over 95% of the job window (partial coverage)");
  await expect(assignments).toContainText("Average read rate0 B/s over measured intervals");
  await expect(assignments).toContainText("Average write rate37 KiB/s over measured intervals");
  await expect(assignments).toContainText("Disk usedsampled peak 2 MiB across 8 gauge samples");
  await expect(assignments).toContainText("(point-in-time gauge, not interval coverage)");
});

test("advisory runner sizing loads comparable cohorts and handles unavailable and error states", async ({page}) => {
  const now = Date.now();
  const at = new Date(now).toISOString();
  const baseCohort = {
    policy_version: "job-sizing-cohort-policy/v2", advisory_version: "job-sizing-advisory/v2",
    outcome: "increase_advised",
    scope: {source: "fixture", repository_id: "9007199254740993", workflow_id: "7"},
    identity: {matrix: "", profile: "small", revision: "3"},
    window: {from: new Date(now - 30*86400000).toISOString(), as_of: at, latest_completion_max_age_ns: "604800000000000"},
    freshness: {latest_primary_completion: new Date(now - 3600000).toISOString(), age_ns: "3600000000000", fresh: true},
    coverage: "complete",
    samples: {eligible: 20, primary: 20, retried: 0, successful: 20, at_risk: 0, unknown: 0, unsuccessful: 0, throttled: 0, oom: 0, disk_full: 0, external_builder: 0, qualifying_cpu: 20, qualifying_ram: 20},
    observed: {cpu_peak_milli: "1800", ram_peak_bytes: "3221225472", cpu_saturated: 18, ram_saturated: 0},
    installed: {cpu_milli: "2000", ram_bytes: "4294967296"},
    cpu: {state: "increase_advised", suggested: "2250", reason: ""},
    ram: {state: "unchanged", suggested: null, reason: ""},
    uncertainty: "sampled_peak_bound",
    host: {known: false, host: "", cpu_budget_milli: null, cpu_allocated_milli: null, cpu_headroom_milli: null, ram_budget_bytes: null, ram_allocated_bytes: null, ram_headroom_bytes: null, fit: "unknown"},
    warnings: ["sustained_cpu_pressure"],
    disk: {state: "observed", peak_bytes: "1073741824", suggested_bytes: "1342177280", samples: 20, qualified: 20},
    confidence: "low", confidence_reason: "minimum_samples_span_and_coverage",
    percentiles: {cpu_p50_milli: "1750", cpu_p95_milli: "1800", ram_p50_bytes: "3000000000", ram_p95_bytes: "3221225472", disk_p95_bytes: "1073741824"},
    runner_size: {state: "tier_advised", current: "small", recommended: "medium", cpu_milli: "4000", ram_bytes: "8589934592", disk_bytes: "21474836480", reason: "smallest_configured_tier_meets_observed_target"},
    right_sizing_review: {state: "not_candidate", reason: "increase_advised_or_blocked"},
    rejected: [], incomparable: 1, unverifiable: 0, foreign: 0,
  };
  const secondCohort = {
    ...baseCohort,
    scope: {source: "fixture", repository_id: "9007199254740993", workflow_id: "9"},
    identity: {matrix: "", profile: "medium", revision: "1"},
    outcome: "unchanged",
    observed: {cpu_peak_milli: "500", ram_peak_bytes: "1073741824", cpu_saturated: 0, ram_saturated: 0},
    installed: {cpu_milli: "4000", ram_bytes: "8589934592"},
    cpu: {state: "unchanged", suggested: null, reason: ""},
    confidence: "high", confidence_reason: "forty_samples_fourteen_days_full_coverage",
    percentiles: {cpu_p50_milli: "480", cpu_p95_milli: "500", ram_p50_bytes: "1000000000", ram_p95_bytes: "1073741824", disk_p95_bytes: "1073741824"},
    runner_size: {state: "current_sufficient", current: "medium", recommended: "medium", cpu_milli: null, ram_bytes: null, disk_bytes: null, reason: "installed_tier_meets_observed_target"},
    right_sizing_review: {state: "review_candidate", reason: "sustained_low_p95_requires_manual_multi_window_review"},
  };
  let mode = "observed";
  await page.route(overviewRoute,route=>route.fulfill({json:{...overview,ci_health_available:true,ci_health_sizing_available:true}}));
  await page.route("**/admin/api/v1/ci-health/sizing",route=>{
    expect(route.request().method()).toBe("GET");
    expect(route.request().headers().authorization).toBe("Bearer " + token);
    if (mode === "error") return route.fulfill({status:500,body:"unavailable"});
    if (mode === "unavailable") return route.fulfill({json:{state:"unavailable",sizing:null}});
    return route.fulfill({json:{state:"observed",observed_at:at,sizing:baseCohort,cohorts:[baseCohort,secondCohort]}});
  });
  await page.goto("/");
  await login(page);
  await page.getByRole("link",{name:"Runner sizing",exact:true}).click();
  const sizing=page.getByRole("region",{name:"Runner sizing (advisory)"});
  await sizing.getByRole("button",{name:"Load sizing snapshot"}).click();
  await expect(sizing).toContainText("Low confidence (minimum gate met)");
  await expect(sizing).toContainText("CPU p50 / p95");
  await expect(sizing).toContainText("1750 / 1800 millicores");
  await expect(sizing).toContainText("small → medium");
  await expect(sizing).toContainText("Suggested volume floor with 25% headroom: 1342177280 bytes");
  await expect(sizing.getByRole("button",{name:/apply/i})).toHaveCount(0);
  await sizing.getByRole("combobox",{name:"Comparable workflow cohort"}).selectOption({index:1});
  await expect(sizing).toContainText("High confidence");
  await expect(sizing).toContainText("Candidate for manual smaller-size review");
  await expect(sizing).toContainText("Keep medium");

  mode = "unavailable";
  await sizing.getByRole("button",{name:"Refresh sizing snapshot"}).click();
  await expect(sizing).toContainText("Advisory runner sizing is unavailable.");
  mode = "error";
  await sizing.getByRole("button",{name:"Load sizing snapshot"}).click();
  await expect(sizing).toContainText("Advisory runner sizing is unavailable.");
});

test("weekly assignment comparison follows exact job filters and preserves missing measurements", async ({page}) => {
  const now = Date.now();
  const at = ms => new Date(now + ms).toISOString();
  const payload = timing(at(0));
  payload.coverage = "observed_subset";
  const a = payload.timing.attempts[0];
  const row = {source:a.source, repository_id:a.repository_id, workflow_id:a.workflow_id, run_id:a.run_id,
    attempt:a.attempt, job_id:a.jobs[1].id, runner_id:"9007199254741019", server:"east", profile:"build", revision:"17",
    started_at:at(-202000), completed_at:at(-2000), observed_at:at(-1000), conclusion:"failure",
    execution:{basis:"observed_endpoints",nanoseconds:"200000000000"}, allocated_millicpu:"2000", allocated_ram_mib:"1024", allocated_disk_mib:"4096"};
  const previous = -8 * 86400000;
  payload.recorded_jobs = {expires_at:at(110000), jobs:[row, {...row, run_id:"9007199254740994", job_id:"9007199254740999",
    runner_id:"9007199254741018", started_at:at(previous-202000), completed_at:at(previous-2000), observed_at:at(previous-1000), conclusion:"success",
    first_sample_at:at(previous-201000),last_sample_at:at(previous-11000),
    measured_runner_allocation:{samples:8,window_ns:"200000000000",
      cpu:{covered_ns:"190000000000",complete:false,average_millicpu:"1800",peak_interval_millicpu:"1980"},
      ram:{covered_ns:"190000000000",complete:false,mean_bytes:"524288000",sample_peak_bytes:"536870912",gauge_samples:8},
      disk:{state:"verified",version:"disk-measured/v2",read:{bytes:"0",covered_ns:"180000000000",complete:false}}}}]};
  await page.route(overviewRoute,route=>route.fulfill({json:{...overview,ci_health_available:true}}));
  await page.route(timingRoute,route=>{
    expect(route.request().headers()["x-garm-ci-recorded-results"]).toBe("leased-v1");
    return route.fulfill({json:payload});
  });
  await page.goto("/");
  await login(page);
  await page.getByRole("button",{name:"Load timing snapshot"}).click();
  const assignments = page.getByRole("region",{name:"Recorded runner assignments"});
  await expect(assignments).toContainText("Completed · Failure");
  await assignments.getByText("Compare weekly runner usage").click();
  await assignments.getByLabel("Assignment metric").selectOption("read");
  const rows = assignments.getByRole("table",{name:"Weekly assignment comparison"}).getByRole("row");
  const recent = rows.filter({hasText:"Last 7 days"});
  const prior = rows.filter({hasText:"Previous 7 days"});
  await expect(recent).toContainText("Failure 1");
  await expect(recent).toContainText("0 of 1");
  await expect(recent.getByText("Unavailable",{exact:true})).toHaveCount(3);
  await expect(prior).toContainText("Success 1");
  await expect(prior.getByText("0 B",{exact:true})).toHaveCount(3);
  const filters = page.getByRole("group",{name:"Filter workflow history"});
  await filters.getByLabel("Job ID",{exact:true}).fill(row.job_id);
  await expect(prior).toContainText("No observations");
  await filters.getByLabel("Runner registration ID").fill("9007199254741018");
  await expect(assignments).toContainText("No recorded assignments match");
  await filters.getByRole("button",{name:"Clear filters"}).click();
  await expect(assignments).toContainText("Completed · Success");
});
