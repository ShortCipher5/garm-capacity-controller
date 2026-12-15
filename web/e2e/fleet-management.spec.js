import { chromium, expect, test } from "@playwright/test";
import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const read = "a".repeat(64);
const write = "c".repeat(64);
const repositories = [
  { id: "00000000-0000-4000-8000-000000000002", pool: "00000000-0000-4000-8000-000000000001" },
  { id: "00000000-0000-4000-8000-000000000004", pool: "00000000-0000-4000-8000-000000000003" },
];
let fixtureDir, fixture, browser, endpoint;
const fixtureAuthorization = randomBytes(32).toString("hex");

// Use a fresh ledger and independent local TLS identity. Earlier browser
// scenarios can change the other fixture's inventory, revision, and sources.
test.beforeAll(async () => {
  test.setTimeout(120_000);
  fixtureDir = await mkdtemp(join(tmpdir(), "garm-fleet-e2e-"));
  const directory = fileURLToPath(new URL("../", import.meta.url));
  const executable = process.env.GARM_E2E_FIXTURE_BINARY || join(fixtureDir, "browser-fixture");
  const spkiFile = join(fixtureDir, "admin-spki");
  if (!process.env.GARM_E2E_FIXTURE_BINARY) await promisify(execFile)(process.env.GO_BINARY || "go", ["build", "-o", executable, "./e2e/server"], { cwd: directory });
  fixture = spawn(executable, [], { cwd: directory, stdio: ["ignore", "ignore", "pipe"], env: {
    ...process.env, GARM_E2E_LISTEN: "127.0.0.1:0", GARM_E2E_SPKI_FILE: spkiFile, GARM_E2E_RECONCILE_TOKEN: fixtureAuthorization,
  } });
  const lines = createInterface({ input: fixture.stderr });
  try {
    for await (const line of lines) {
      const match = line.match(/Disposable browser fixture ready on (https:\/\/127\.0\.0\.1:\d{1,5})$/);
      if (match) { endpoint = match[1]; break; }
    }
  } finally {
    lines.close();
  }
  expect(endpoint).toBeTruthy();
  const spki = (await readFile(spkiFile, "utf8")).trim();
  expect(spki).toMatch(/^[A-Za-z0-9+/]{43}=$/);
  browser = await chromium.launch({
    args: [`--ignore-certificate-errors-spki-list=${spki}`],
    ...(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}),
  });
});

test.afterAll(async () => {
  await browser?.close();
  if (fixture && fixture.exitCode === null && fixture.signalCode === null) {
    const exited = once(fixture, "exit");
    fixture.kill("SIGTERM");
    await exited;
  }
  if (fixtureDir) await rm(fixtureDir, { recursive: true, force: true });
});

async function connect(page) {
  await page.getByLabel("Admin read token").fill(read);
  await page.getByRole("button", { name: "Connect read-only" }).click();
  await expect(page.getByRole("heading", { name: "Allocation overview" })).toBeVisible();
}

function navigate(page, name) {
  return page.getByRole("navigation", { name: "Fleet navigation" }).getByRole("link", { name, exact: true }).click();
}

async function enroll(page, host) {
  const discovery = page.locator("#server-discovery");
  await discovery.getByLabel("Discovery management token").fill(write);
  await discovery.getByRole("button", { name: "Discover candidate-discover", exact: true }).click();
  await discovery.getByRole("button", { name: "Enroll this host", exact: true }).click();
  await discovery.getByLabel("New host name", { exact: true }).fill(host);
  await discovery.getByLabel("Budget runners", { exact: true }).fill("4");
  await discovery.getByLabel("Enrollment management token", { exact: true }).fill(write);
  await discovery.getByRole("button", { name: "Enroll host", exact: true }).click();
  const card = page.locator(`#servers [data-host="${host}"]`);
  await expect(card.getByRole("heading", { name: host, exact: true })).toBeVisible();
  await expect(card.getByText("New claims paused", { exact: true })).toBeVisible();
}

async function createSize(panel, size, profile, cpu, memory) {
  await panel.getByRole("button", { name: "New profile", exact: true }).click();
  const form = panel.locator(".profile-form");
  await form.getByLabel("Starting size").selectOption(size);
  await expect(form.getByLabel("CPU (vCPUs)")).toHaveValue(cpu);
  await expect(form.getByLabel("Memory (MiB)")).toHaveValue(memory);
  await form.getByLabel("Profile name").fill(profile);
  await form.getByLabel("Profile management write token").fill(write);
  await form.getByRole("button", { name: "Save profile", exact: true }).click();
  await expect(panel.getByRole("row").filter({ hasText: profile })).toContainText(`${cpu} vCPU`);
}

async function confirmRepositoryAction(lifecycle, button, reason) {
  await lifecycle.getByRole("button", { name: button, exact: true }).click();
  const confirm = lifecycle.getByRole("form", { name: "Confirm repository lifecycle action" });
  await confirm.getByLabel("Audit reason").fill(reason);
  await confirm.getByLabel("Management write token").fill(write);
  await confirm.getByRole("button", { name: "Apply reviewed action" }).click();
}

test("configure a fleet and recover the saved state after navigation and reload", async () => {
  test.setTimeout(160_000);
  const page = await browser.newPage({ baseURL: endpoint });
  page.setDefaultTimeout(25_000);
  try {
    const mutations = [];
    page.on("request", request => {
      const target = new URL(request.url());
      if (target.pathname.startsWith("/admin/api/") && request.method() !== "GET") {
        mutations.push({ path: target.pathname, authorization: request.headerValue("authorization") });
      }
    });
    await page.goto("/");
    await connect(page);
    await navigate(page, "Servers");
    await page.locator("#server-discovery").getByRole("button", { name: "Load discovery profiles", exact: true }).click();
    await enroll(page, "journey-east");
    await enroll(page, "journey-west");

    await navigate(page, "Runner profiles");
    const profiles = page.locator("#profile-management");
    await createSize(profiles, "small", "journey-small", "1", "2048");
    await createSize(profiles, "medium", "journey-medium", "2", "4096");
    await createSize(profiles, "heavy", "journey-heavy", "4", "8192");

    // The disposable inventory actor re-observes the fleet after enrollment
    // closed readiness. App controls still have no access to that credential.
    const fixtureReconcile = token => page.evaluate(async credential => (await fetch("/__fixture/fleet-reconcile", {
      method: "POST", headers: { Authorization: `Bearer ${credential}` }, credentials: "omit", redirect: "error",
    })).status, token);
    expect(await fixtureReconcile(read)).toBe(401);
    const reconciled = await fixtureReconcile(fixtureAuthorization);
    expect(reconciled).toBe(204);
    await page.getByRole("button", { name: "Refresh snapshot", exact: true }).click();

    await navigate(page, "Scaling groups");
    const policy = page.locator("#broker-policy");
    await policy.getByRole("button", { name: "Reload policy (discard edits)", exact: true }).click();
    const registryRead = page.waitForResponse(response => new URL(response.url()).pathname === "/admin/api/v1/garm");
    await policy.getByRole("button", { name: "Load registered repositories and pools", exact: true }).click();
    const registry = await registryRead;
    expect(registry.status()).toBe(200);
    const registered = await registry.json();
    expect(registered.settings_available).toBe(true);
    expect(registered.settings.repositories.map(repository => repository.id).sort()).toEqual(repositories.map(repository => repository.id));
    for (const [index, repository] of repositories.entries()) {
      await policy.getByRole("combobox", { name: "Registered repository" }).selectOption(repository.id);
      await policy.getByRole("checkbox", { name: new RegExp(repository.pool) }).check();
      await policy.getByRole("button", { name: "Add selection to policy draft", exact: true }).click();
      const row = policy.getByRole("heading", { name: `Repository row ${index + 1}`, exact: true }).locator("xpath=..");
      await row.getByLabel("Repository runner cap").fill(String(index + 2));
      await row.getByLabel("Pool runner cap").fill(String(index + 2));
      await row.getByLabel("Warm idle target").fill("1");
      await row.getByLabel("Fairness weight").fill(String(index + 1));
      await row.getByLabel("Scheduling priority").fill(String(5 - index));
    }
    await policy.getByRole("button", { name: "Add server group", exact: true }).click();
    await policy.getByLabel("Group name", { exact: true }).fill("Fleet journey");
    await policy.getByLabel("CPU ceiling (millicores)").fill("8000");
    await policy.getByLabel("RAM ceiling (MiB)").fill("12288");
    await policy.getByLabel("Disk ceiling (MiB)").fill("81920");
    await policy.getByLabel("Runner slot ceiling").fill("4");
    await policy.getByLabel("Server journey-east", { exact: true }).check();
    await policy.getByLabel("Server journey-west", { exact: true }).check();
    for (const repository of repositories) await policy.getByLabel(`All pools of ${repository.id}`, { exact: true }).check();
    await policy.getByText("Compare draft with last loaded policy", { exact: true }).click();
    await expect(policy.getByRole("row").filter({ hasText: "Group policy" })).toContainText("Fleet journey");
    await policy.getByLabel("Separate management token").fill(write);
    await policy.getByRole("button", { name: "Save capacity policy", exact: true }).click();
    await expect(policy.getByText(/Capacity policy saved/)).toBeVisible();
    await expect(policy.getByLabel("Separate management token")).toHaveValue("");

    await navigate(page, "Repositories");
    await page.getByRole("button", { name: "Load linked repositories", exact: true }).click();
    const lifecycle = page.getByRole("region", { name: "Repository lifecycle and safe removal" });
    await lifecycle.getByRole("combobox", { name: "Repository", exact: true }).selectOption(repositories[0].id);
    await lifecycle.getByRole("button", { name: "Inspect repository lifecycle", exact: true }).click();
    await expect(lifecycle.getByText(/max_runners=2, 1 pool\(s\), claims active/)).toBeVisible();
    await confirmRepositoryAction(lifecycle, "Pause new repository placements", "Exercise fleet maintenance pause");
    await expect(lifecycle.getByText(/max_runners=0, 1 pool\(s\), claims paused/)).toBeVisible();
    await confirmRepositoryAction(lifecycle, "Resume repository placements", "Resume after fleet maintenance");
    await expect(lifecycle.getByText(/max_runners=2, 1 pool\(s\), claims active/)).toBeVisible();

    await navigate(page, "Servers");
    const east = page.locator('#servers [data-host="journey-east"]');
    await east.getByRole("link", { name: /Manage journey-east/ }).click();
    const management = page.locator("#management");
    await expect(management.getByRole("option", { name: "Enable placement after reconciliation" })).toBeDisabled();
    await expect(east.getByText("New claims paused", { exact: true })).toBeVisible();
    await expect(page.locator('#servers [data-host="host-a"]').getByRole("region", { name: "Recorded runner states" })
      .getByText("Held", { exact: true }).locator("xpath=..").locator("dd")).toHaveText("1");

    await navigate(page, "Scaling groups");
    await navigate(page, "Runner profiles");
    await page.goBack();
    await expect(page).toHaveURL(/#broker-policy$/);
    await page.reload();
    await connect(page);
    await expect(policy.getByLabel("Group name", { exact: true })).toHaveValue("Fleet journey");
    await expect(policy.getByLabel("Disk ceiling (MiB)")).toHaveValue("81920");
    await expect(policy.getByLabel("Server journey-east", { exact: true })).toBeChecked();
    await expect(policy.getByLabel("Server journey-west", { exact: true })).toBeChecked();
    for (const repository of repositories) await expect(policy.getByLabel(`All pools of ${repository.id}`, { exact: true })).toBeChecked();
    await expect(profiles.getByRole("row").filter({ hasText: "journey-small" })).toContainText("1 vCPU");
    await expect(profiles.getByRole("row").filter({ hasText: "journey-heavy" })).toContainText("4 vCPU");
    expect(mutations.map(mutation => mutation.path)).toEqual([
      "/admin/api/v1/hosts", "/admin/api/v1/hosts", "/admin/api/v1/profiles", "/admin/api/v1/profiles", "/admin/api/v1/profiles",
      "/admin/api/v1/broker-policy", "/admin/api/v1/garm/repository-pause", "/admin/api/v1/garm/repository-resume",
    ]);
    expect(await Promise.all(mutations.map(mutation => mutation.authorization))).toEqual(Array(mutations.length).fill(`Bearer ${write}`));
    const storage = await page.evaluate(() => JSON.stringify({ local: { ...localStorage }, session: { ...sessionStorage } }));
    expect(storage.includes(read) || storage.includes(write)).toBe(false);
  } catch (error) {
    if (!page.isClosed()) await test.info().attach("operator view", { body: await page.locator("main").ariaSnapshot(), contentType: "text/plain" });
    throw error;
  } finally {
    await page.close();
  }
});
