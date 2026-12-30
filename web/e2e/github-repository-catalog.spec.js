import { expect } from "@playwright/test";
import { test } from "./fixtures.js";

const token = "a".repeat(64);
const overviewPath = "/admin/api/v1/overview";
const catalogPath = "/admin/api/v1/github-repository-catalog";
const first = { id: "9007199254740993", owner_id: "12", owner: "fixture", name: "other-repository" };
const selected = { id: "9223372036854775807", owner_id: "12", owner: "fixture", name: "reviewed-repository" };

const resources = { cpu_millis: 0, ram_mib: 0, runners: 0 };
const overview = {
  mode: "experimental-ledger",
  management_enabled: false,
  policy_revision: "f".repeat(64),
  experimental_provisioning_enabled: false,
  admission_ready: false,
  epoch: 0,
  immutable_execution_plans: 0,
  legacy_unplanned_reservations: 0,
  legacy_source_preparations: 0,
  observed_at: "2026-01-01T00:00:00Z",
  global: { budget: resources, allocated: resources },
  hosts: [],
  pools: [],
  states: {},
  events: [],
};

test("mounted repository catalog is authorized, exact, read-only, and reset-safe", async ({ page, baseURL }) => {
  const fixtureOrigin = new URL(baseURL).origin;
  let eligible = false;
  let archived = false;
  const detailPath = catalogPath + "/" + selected.id;
  const unexpected = [];
  const reads = [];
  const browserErrors = [];
  let available = false;
  let holdDetail = false;
  let freshDetail = false;
  let detailStarted, releaseDetail;
  const started = new Promise((resolve) => { detailStarted = resolve; });
  const held = new Promise((resolve) => { releaseDetail = resolve; });

  // An earlier fetch may deliver despite a local cancellation. Deliberately
  // let exactly one held detail response arrive, so the test exercises the
  // mounted client's generation guard rather than only transport cancellation.
  await page.addInitScript((path) => {
    const fetcher = globalThis.fetch.bind(globalThis);
    globalThis.fetch = (input, options) => {
      if (globalThis.__catalogFixtureIgnoreNextAbort === true && input === path && options?.method === "GET") {
        globalThis.__catalogFixtureIgnoreNextAbort = false;
        const deliver = { ...options };
        delete deliver.signal;
        return fetcher(input, deliver);
      }
      return fetcher(input, options);
    };
  }, detailPath);

  page.on("pageerror", (error) => browserErrors.push(error.message));
  // Never allow an unexpected request to leave the isolated browser fixture.
  await page.route("**/*", (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== fixtureOrigin || (url.pathname.startsWith("/admin/api/") && request.method() !== "GET")) {
      unexpected.push(url.pathname);
      return route.abort();
    }
    return route.fallback();
  });
  await page.route("**" + overviewPath, (route) => {
    const request = route.request();
    expect(request.method()).toBe("GET");
    expect(request.postData()).toBeNull();
    if (request.headers().authorization !== `Bearer ${token}`) return route.fulfill({ status: 401 });
    const value = available ? { ...overview, repository_catalog_available: true } : overview;
    return route.fulfill({ status: 200, json: value });
  });
  await page.route("**" + catalogPath + "**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    expect(url.origin).toBe(fixtureOrigin);
    expect(url.search).toBe("");
    expect(request.method()).toBe("GET");
    expect(request.headers().authorization).toBe(`Bearer ${token}`);
    expect(request.postData()).toBeNull();
    reads.push(url.pathname);
    if (url.pathname === catalogPath) {
      return route.fulfill({ status: 200, json: { registration_available: false, repositories: [first, selected] } });
    }
    if (eligible) {
      const repository = url.pathname === detailPath ? selected : first;
      expect(url.pathname).toBe(catalogPath + "/" + repository.id);
      return route.fulfill({ json: { registration_available: false, repository, archived, disabled: false } });
    }
    expect(url.pathname).toBe(detailPath);
    if (holdDetail) {
      detailStarted();
      await held;
      return route.fulfill({ status: 200, json: {
        registration_available: false,
        repository: { ...selected, name: "late-fixture-result" },
        archived: true,
        disabled: false,
      } });
    }
    return route.fulfill({ status: 200, json: {
      registration_available: false,
      repository: freshDetail ? { ...selected, name: "fresh-fixture-result" } : selected,
      archived: false, disabled: true,
    } });
  });

  const panel = page.locator("#github-repository-catalog");
  const nav = page.getByRole("link", { name: "Repository catalog", exact: true });
  const login = page.getByLabel("Admin read token");
  async function connect(readToken) {
    await login.fill(readToken);
    await page.getByRole("button", { name: "Connect read-only", exact: true }).click();
  }

  try {
    await page.goto("/");
    await expect(panel).toHaveCount(0);
    await connect("b".repeat(64));
    await expect(page.getByRole("alert")).toContainText("token rejected");
    await expect(nav).toHaveCount(0);
    expect(reads).toEqual([]);

    await connect(token);
    await expect(page.getByRole("heading", { name: "Allocation overview" })).toBeVisible();
    await expect(panel).toHaveCount(0);
    await expect(nav).toHaveCount(0);

    available = true;
    await page.getByRole("button", { name: "Refresh snapshot", exact: true }).click();
    await expect(nav).toBeVisible();
    await nav.click();
    await expect(panel.getByRole("heading", { name: "GitHub repository catalog" })).toBeVisible();
    await expect(panel).toContainText("Registration is unavailable.");
    expect(reads).toEqual([]);

    await panel.getByRole("button", { name: "Load repository catalog" }).click();
    const picker = panel.getByLabel("Repository", { exact: true });
    await expect(picker).toBeVisible();
    await expect(picker.locator("option")).toHaveCount(3);
    const reviewButton = panel.getByRole("button", { name: "Review repository", exact: true });
    await expect(reviewButton).toBeDisabled();
    await picker.selectOption(selected.id);
    await expect(picker).toHaveValue(selected.id);
    await reviewButton.click();
    await expect(panel).toContainText("Repository ID: " + selected.id);
    await expect(panel).toContainText("Archived: No. Disabled: Yes.");
    await expect(panel.getByRole("button", { name: /register|link|activate|enable|save|apply/i })).toHaveCount(0);
    const add = panel.getByRole("button", { name: "Add to onboarding checklist" });
    await expect(add).toHaveCount(0);
    expect(reads).toEqual([catalogPath, detailPath]);

    holdDetail = true;
    await page.evaluate(() => { globalThis.__catalogFixtureIgnoreNextAbort = true; });
    await reviewButton.click();
    await started;
    await expect(panel).not.toContainText("Repository ID:");
    const refreshButton = page.getByRole("button", { name: "Refresh snapshot", exact: true });
    const refreshed = page.waitForResponse((response) =>
      new URL(response.url()).pathname === overviewPath && response.status() === 200);
    await refreshButton.click();
    await refreshed;
    await expect(refreshButton).toBeEnabled();
    await expect(nav).toBeVisible();
    await expect(picker).toHaveValue(selected.id); // The already selected panel is still mounted.

    const delivered = page.waitForResponse((response) =>
      new URL(response.url()).pathname === detailPath && response.status() === 200);
    releaseDetail();
    expect((await (await delivered).json()).repository.name).toBe("late-fixture-result");
    await expect(reviewButton).toBeEnabled(); // The obsolete request settled.
    await expect(panel).not.toContainText("late-fixture-result");
    await expect(panel).not.toContainText("Repository ID:");

    holdDetail = false;
    freshDetail = true;
    await reviewButton.click();
    await expect(panel).toContainText("fresh-fixture-result");
    await expect(panel).toContainText("Repository ID: " + selected.id);
    await expect(panel).not.toContainText("late-fixture-result");

    await expect(panel).toContainText("Identity changed");
    await expect(add).toHaveCount(0);
    eligible = true;
    for (const row of [selected, first]) {
      await picker.selectOption(row.id);
      await reviewButton.click();
      await add.click();
      await expect(add).toBeDisabled();
    }
    const checklist = panel.getByRole("region", { name: "Repository onboarding checklist" });
    await expect(checklist).toContainText(selected.id);
    await expect(checklist).toContainText(first.id);
    const retained = await checklist.innerText();
    const beforeComparison = [...reads];
    await panel.getByText("Rehearse installation replacement offline", { exact: true }).click();
    await panel.getByRole("button", { name: "Compare fixture installations" }).click();
    await expect(panel).toContainText("Gained visibility · 103");
    await expect(panel).toContainText("Lost visibility · 102");
    await expect(panel).toContainText("Original 102 · name reused");
    const receipts = panel.getByRole("button", { name: "Export redacted receipt" });
    await expect(receipts).toHaveCount(2);
    const downloaded = page.waitForEvent("download");
    await receipts.first().click();
    const chunks = [];
    for await (const chunk of await (await downloaded).createReadStream()) chunks.push(chunk);
    const receipt = JSON.parse(Buffer.concat(chunks).toString());
    expect(receipt.original.firstUnresolved).toBeNull();
    expect(receipt.candidate.firstUnresolved).toBe("discovery");
    for (const report of [receipt.original, receipt.candidate]) {
      expect(Object.keys(report).sort()).toEqual(["checks", "firstUnresolved", "revision", "simulation"]);
      expect(report.checks.map(check => check.name)).toEqual(["discovery", "registration", "route", "workflow"]);
      for (const check of report.checks) expect(Object.keys(check).sort()).toEqual(["name", "status", "version"]);
    }
    await panel.getByRole("button", { name: "Cancel comparison" }).click();
    await expect(receipts).toHaveCount(0);
    expect(await checklist.innerText()).toBe(retained);
    expect(reads).toEqual(beforeComparison);
    expect(unexpected).toEqual([]);
    await checklist.getByRole("button", { name: "Remove " + first.name + " from checklist" }).click();
    await expect(checklist).not.toContainText(first.id);
    await add.click();
    archived = true;
    await reviewButton.click();
    await expect(panel).toContainText("Onboarding blocked");
    await expect(add).toHaveCount(0);
    await expect(checklist).not.toContainText(first.id);
    await expect(checklist).toContainText(selected.id);
    await panel.getByRole("button", { name: "Refresh repository catalog" }).click();
    await expect(checklist).toHaveCount(0);
    await expect(picker).toHaveValue("");
    await page.getByRole("button", { name: "Disconnect", exact: true }).click();
    await expect(login).toHaveValue("");
    await expect(panel).toHaveCount(0);
    await expect(page.getByText("fresh-fixture-result", { exact: false })).toHaveCount(0);
    available = false;
    await connect(token);
    await expect(page.getByRole("heading", { name: "Allocation overview" })).toBeVisible();
    await expect(nav).toHaveCount(0);
    await expect(panel).toHaveCount(0);
    const firstPath = catalogPath + "/" + first.id;
    expect(reads).toEqual([catalogPath, detailPath, detailPath, detailPath, detailPath, firstPath, firstPath, catalogPath]);
    expect(unexpected).toEqual([]);
    expect(browserErrors).toEqual([]);
  } finally {
    releaseDetail();
  }
});

test("private checklist rechecks identity and access after interrupted onboarding", async ({ page, baseURL }) => {
  const rows = ["blue", "gray", "green", "red"].map((name, index) =>
    ({ ...first, id: String(index + 101), name }));
  const panel = page.locator("#github-repository-catalog");
  const checklist = panel.getByRole("region", { name: "Repository onboarding checklist" });
  const secret = "synthetic checklist phrase";
  let changed = false;
  const unexpected = [], details = [];
  await page.route("**/*", route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin === new URL(baseURL).origin && request.method() === "GET") {
      if (!url.pathname.startsWith("/admin/api/")) return route.fallback();
      if (request.headers().authorization !== "Bearer " + token) return route.fulfill({ status: 401 });
      if (url.pathname === overviewPath) {
        return route.fulfill({ json: { ...overview, repository_catalog_available: true } });
      }
      // The dashboard also reads these two resources on each sign-in.
      if (["/admin/api/v1/profiles", "/admin/api/v1/broker-policy"].includes(url.pathname) && !url.search)
        return route.fulfill({ status: 404 });
      const repositories = changed ? [{ ...rows[0], name: "blue-next" }, rows[2], rows[3]] : rows;
      if (url.pathname === catalogPath) return route.fulfill({ json: { registration_available: false, repositories } });
      const repository = repositories.find(r => url.pathname === catalogPath + "/" + r.id);
      if (repository) {
        details.push(repository.id);
        return route.fulfill({ json: {
          registration_available: false, repository, disabled: false, archived: changed && repository.id === "103",
        } });
      }
    }
    unexpected.push(url.pathname);
    return route.abort();
  });
  const target = { target_id: "testhost", address: "192.0.2.20", port: 22, admin_user: "setup",
    host_key: "ssh-ed25519 fixture-public", admin_key_fingerprint: "SHA256:fixture", recipe_sha256: "a".repeat(64) };
  const ids = ["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"];
  const handoffs = [];
  await page.route("**/admin/api/v1/incus-setup", route => {
    expect(route.request().method()).toBe("GET");
    return route.fulfill({ json: { targets: [{ ...target, repository_handoff_target: target.target_id, repository_handoff_ids: ids }] } });
  });
  await page.route("**/admin/api/v1/incus-setup/repository-handoff/status", route => {
    const req = route.request();
    expect(req.method()).toBe("POST");
    expect(req.headers().authorization).toBe("Bearer " + "c".repeat(64));
    const id = req.postDataJSON().repository_id;
    const row = rows[ids.indexOf(id) + 2];
    handoffs.push(id);
    return route.fulfill({ json: {
      target: target.target_id, repository_id: id, owner: row.owner, name: row.name,
      link_id: "55555555-5555-4555-8555-555555555555", github_id: row.id, github_owner_id: row.owner_id,
      credential_name: "native-app", credential_id: 27, credential_updated_at: "2026-01-01T00:00:00Z",
      observed_at: new Date().toISOString(), forge_endpoint: "github", status: "linked_verified_native_registration",
    } });
  });
  async function connect() {
    await page.getByLabel("Admin read token").fill(token);
    await page.getByRole("button", { name: "Connect read-only", exact: true }).click();
    await page.getByRole("link", { name: "Repository catalog", exact: true }).click();
    await panel.getByText("Save or resume onboarding plan", { exact: true }).click();
  }
  await page.goto("/");
  await connect();
  await panel.getByRole("button", { name: "Load repository catalog" }).click();
  for (const row of rows) await panel.getByRole("checkbox", { name: "fixture/" + row.name }).check();
  await panel.getByText("Check and add selected (4)", { exact: true }).click();
  await expect(checklist).toContainText("Onboarding checklist (4)");
  await page.getByRole("navigation", { name: "Fleet navigation" })
    .getByRole("link", { name: "Servers", exact: true }).click();
  await page.locator("#ssh-target-registration > summary").click();
  const setup = page.getByRole("region", { name: "Install or configure Incus" });
  await setup.getByLabel("Incus setup token").fill("d".repeat(64));
  await setup.getByRole("button", { name: "Load targets and installation status" }).click();
  await setup.getByLabel("Incus setup target").selectOption(target.target_id);
  for (const id of ids) {
    await setup.getByLabel("Commissioned native repository").selectOption(id);
    await setup.getByLabel("Repository handoff management token").fill("c".repeat(64));
    await setup.getByText("Check verified repository link").click();
    await expect(checklist).toContainText(id);
  }
  await page.getByRole("link", { name: "Repository catalog", exact: true }).click();
  const phrase = panel.getByLabel("Plan passphrase");
  await phrase.fill(secret);
  await panel.getByText("Save private plan", { exact: true }).click();
  await expect(panel).toContainText("Encrypted on this browser");
  await expect(phrase).toHaveValue("");
  const saved = () => page.evaluate(() => localStorage.getItem("fleet.local.v1.onboarding"));
  const envelope = await saved();
  expect(Object.keys(JSON.parse(envelope)).sort()).toEqual(["expires", "iv", "payload", "salt"]);
  for (const value of [secret, token, "fixture", "blue"]) expect(envelope).not.toContain(value);
  changed = true;
  details.length = 0;
  await page.reload();
  await expect(panel).toHaveCount(0);
  await connect();
  await expect(checklist).toHaveCount(0);
  await phrase.fill("wrong fixture passphrase");
  await panel.getByText("Resume private plan", { exact: true }).click();
  await expect(panel).toContainText("Cannot open or save");
  expect(details).toEqual([]);
  await phrase.fill(secret);
  await panel.getByText("Resume private plan", { exact: true }).click();
  await expect(panel).toContainText("1 accessible row restored");
  for (const state of ["104 · previous handoff needs verification", "101 · renamed", "103 · archived or disabled", "102 · access unavailable"]) {
    await expect(panel).toContainText(state);
  }
  await expect(checklist).toContainText("Onboarding checklist (1)");
  await expect(checklist).toContainText("fixture/red");
  await expect(checklist).toContainText("Awaiting verified registration");
  expect(details).toEqual(["103", "104"]);
  expect(handoffs).toEqual(ids);
  await phrase.fill(secret);
  await panel.getByLabel(/Optional handoff management token/).fill("c".repeat(64));
  await panel.getByText("Resume private plan", { exact: true }).click();
  await expect(panel).toContainText("104 · registration verified again");
  expect(handoffs).toEqual([...ids, ids[1]]);
  await expect(checklist).toContainText(ids[1]);
  await expect(checklist).not.toContainText(ids[0]);
  await panel.getByText("Discard saved plan", { exact: true }).click();
  await expect(panel).toContainText("Saved plan removed");
  expect(await saved()).toBeNull();
  expect(unexpected).toEqual([]);
});
