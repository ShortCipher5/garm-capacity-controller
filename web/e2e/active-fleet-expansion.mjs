import { chromium, expect } from "@playwright/test";
import { readFile, rename } from "node:fs/promises";
import { getCACertificates, setDefaultCACertificates } from "node:tls";

const fixture = JSON.parse(await readFile(process.argv[2], "utf8"));
if (!/^https:\/\/127\.0\.0\.1:\d{1,5}$/.test(fixture.origin)) throw new Error("A disposable loopback HTTPS fixture is required.");
setDefaultCACertificates([...getCACertificates("default"), await readFile(fixture.ca, "utf8")]);
const browser = await chromium.launch({
  args: [`--ignore-certificate-errors-spki-list=${fixture.spki}`],
  ...(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}),
});

const context = await browser.newContext({ clientCertificates: [{ origin: fixture.origin, certPath: fixture.cert, keyPath: fixture.key }] });
const page = await context.newPage();
page.setDefaultTimeout(15_000);

async function connect() {
  await page.goto(fixture.origin);
  await page.getByLabel("Admin read token").fill(fixture.read);
  await page.getByRole("button", { name: "Connect read-only" }).click();
  await expect(page.getByRole("heading", { name: "Allocation overview" })).toBeVisible();
}

async function refreshUntilReady() {
  await expect(async () => {
    await page.getByRole("button", { name: "Refresh snapshot" }).click();
    await expect(page.getByText(/Admission barrier ready/)).toBeVisible({ timeout: 3000 });
  }).toPass({ timeout: 25_000 });
}

async function setHostMode(host, mode, reason) {
  const manager = page.locator("#management");
  await expect(async () => {
    await refreshUntilReady();
    await manager.getByLabel("Policy control").selectOption("host_mode");
    await manager.getByLabel("Policy target").selectOption(host);
    const modeSelect = manager.getByLabel("New host mode");
    await expect(modeSelect.locator(`option[value="${mode}"]`)).toBeEnabled({ timeout: 10_000 });
    await modeSelect.selectOption(mode);
    await manager.getByLabel("Audit reason").fill(reason);
    await manager.getByRole("button", { name: "Review change" }).click();
    await manager.getByLabel("Management write token", { exact: true }).fill(fixture.write);
    await manager.getByRole("button", { name: "Apply reviewed change" }).click();
    await expect(manager.getByRole("status")).toContainText("The active writer recorded the policy change", { timeout: 5000 });
  }).toPass({ timeout: 45_000 });
}

try {
  await connect();
  await expect(page.locator('#servers [data-host="host-a"]')).toBeVisible();
  await expect(page.locator('#servers [data-host="host-b"]')).toBeVisible();
  await expect(page.locator('#servers [data-host="host-c"]')).toHaveCount(0);

  // 1. Enroll a third server, repository and disabled pool on the live writer.
  const scopes = page.getByRole("region", { name: "Commissioned pools" });
  await scopes.getByText("Before enrolling a new pool", {exact:true}).click();
  await expect(scopes.getByText(/managed stock reader and gateway approvals/)).toBeVisible();
  await scopes.getByRole("button", { name: "Load available enrollments" }).click();
  const enrollForm = scopes.getByRole("form", { name: "Review scope enrollment" });
  await enrollForm.getByLabel("Staged server / pool").selectOption("host-c-pool-c");
  await enrollForm.getByLabel("Runner size").selectOption("small");
  await enrollForm.getByLabel("CPU millicores").first().fill("4000");
  await enrollForm.getByLabel("RAM MiB").first().fill("8192");
  await enrollForm.getByLabel("Disk MiB").first().fill("16384");
  await enrollForm.getByLabel("Runner slots").first().fill("1");
  const createGroup = fixture.group_id !== fixture.original_group;
  await expect(enrollForm.getByLabel("Shared server group")).toHaveValue(fixture.group_id);
  if (createGroup) await enrollForm.getByLabel("New group name").fill("Additional fleet");
  await enrollForm.getByLabel("Management write token").fill(fixture.write);
  await enrollForm.getByRole("button", { name: "Review scope enrollment" }).click();

  const confirmEnroll = scopes.getByRole("form", { name: "Confirm scope enrollment" });
  await expect(confirmEnroll).toBeVisible();
  await expect(confirmEnroll).toContainText("host-c");
  await expect(confirmEnroll).toContainText(fixture.repo_c);
  await expect(confirmEnroll).toContainText(fixture.group_id);
  if (createGroup) await expect(confirmEnroll).toContainText("Additional fleet");
  await expect(confirmEnroll).toContainText("readiness until a fresh complete post-barrier inventory");
  await confirmEnroll.getByLabel("Audit reason").fill("add third host and repository after activation");
  if (createGroup) {
    // Withdraw the fixture bundle after review. Cached trust must not authorize
    // enrollment, and no host should become visible before a valid commit.
    await rename(fixture.bundle, fixture.bundle + ".withdrawn");
    try {
      await confirmEnroll.getByLabel("Management write token").fill(fixture.write);
      await confirmEnroll.getByRole("button", { name: "Enroll scope (starts paused)" }).click();
      await expect(scopes.getByText(/reviewed scope changed/)).toBeVisible();
      await expect(page.locator('#servers [data-host="host-c"]')).toHaveCount(0);
    } finally {
      await rename(fixture.bundle + ".withdrawn", fixture.bundle);
    }
  }
  await confirmEnroll.getByLabel("Management write token").fill(fixture.write);
  await confirmEnroll.getByRole("button", { name: "Enroll scope (starts paused)" }).click();
  await expect(scopes.getByRole("status").first()).toContainText("Server, repository and pool scope enrolled");
  await expect(page.locator('#servers [data-host="host-c"]')).toBeVisible();

  // 2. Fresh three-host inventory opens readiness; enable host-c.
  await setHostMode("host-c", "enabled", "enable verified third host");

  // 3. Enable first-generation pool capacity for the new repository.
  await scopes.getByRole("button", { name: "Load commissioned pools" }).click();
  const rowC = scopes.getByRole("row").filter({ hasText: fixture.pool_c });
  await expect(rowC).toContainText("Ready for first-generation reservation", { timeout: 20_000 });
  await rowC.getByRole("button", { name: "Review first-generation capacity" }).click();
  const enableForm = scopes.getByRole("form", { name: "Enable commissioned pool" });
  await enableForm.getByLabel("New pool runner limit").fill("1");
  await enableForm.getByLabel("Audit reason").fill("enable third repository pool");
  await enableForm.getByLabel("Management write token").fill(fixture.write);
  await enableForm.getByRole("button", { name: "Enable first-generation reservation" }).click();
  await expect(scopes.getByLabel("Pool capacity status")).toContainText("First-generation reservation enabled");

  // 4. Expand shared group limits and add a scaling group for the third host.
  const policy = page.locator("#broker-policy");
  await policy.getByRole("button", { name: "Reload policy (discard edits)", exact: true }).click();
  await expect(policy.getByText("Repository row 3", { exact: true })).toBeVisible();
  const newRepository = policy.locator(".card").filter({has: page.getByRole("heading", {name: "Repository row 3", exact: true})}).last();
  await expect(newRepository).toContainText("New runners need an approved queued job.");
  await expect(newRepository).toContainText("Effective warm idle is 0.");
  await expect(newRepository).toContainText("Commissioned size");
  await expect(newRepository.getByLabel("Warm idle target")).toHaveValue("0");
  await expect(newRepository.getByLabel("Warm idle target")).toBeDisabled();
  if (createGroup) {
    const added = policy.getByRole("group", { name: "Group 2", exact: true });
    await expect(added.getByLabel("Group name", { exact: true })).toHaveValue("Additional fleet");
    await expect(added.getByLabel("Server host-c", { exact: true })).toBeChecked();
    await expect(added.getByLabel(`Pool ${fixture.pool_c}`, { exact: true })).toBeChecked();
  } else {
    const outer = policy.getByRole("group", { name: "Group 1", exact: true });
    await outer.getByLabel("Runner slot ceiling").fill("3");
    await outer.getByLabel("Group scheduling priority").fill("6");
    await outer.getByLabel("Group fairness weight").fill("3");
    await policy.getByRole("button", { name: "Add scaling group", exact: true }).click();
    const nested = policy.getByRole("group", { name: "Group 2", exact: true });
    await nested.getByLabel("Group name", { exact: true }).fill("Third host builds");
    await expect(nested.getByLabel("Group fairness weight")).toHaveCount(0);
    await nested.getByLabel("Server host-c", { exact: true }).check();
    await nested.getByLabel(`Pool ${fixture.pool_c}`, { exact: true }).check();
    await nested.getByLabel("Runner slot ceiling", { exact: true }).fill("1");
    await policy.getByLabel("Separate management token").fill(fixture.write);
    await policy.getByRole("button", { name: "Save capacity policy", exact: true }).click();
    await expect(policy.getByRole("status")).toContainText("Capacity policy saved");
    await policy.getByRole("button", { name: "Reload policy (discard edits)", exact: true }).click();
    await expect(outer.getByLabel("Group scheduling priority")).toHaveValue("6");
    await expect(outer.getByLabel("Group fairness weight")).toHaveValue("3");
  }

  // 5. Detachment preview refuses an unpaused pool with explicit blockers.
  await scopes.getByRole("button", { name: "Load commissioned pools" }).click();
  await rowC.getByRole("button", { name: "Review drain & detach" }).click();
  const previewDetach = scopes.getByRole("form", { name: "Preview scope detachment" });
  await previewDetach.getByLabel("Management write token").fill(fixture.write);
  await previewDetach.getByRole("button", { name: "Check detachment readiness" }).click();
  await expect(scopes.getByText("Detachment is blocked until these conditions clear:")).toBeVisible();
  await expect(scopes).toContainText("Pause the repository and set pool caps and warm idle to zero before detaching.");
  await scopes.getByRole("button", { name: "Close" }).click();

  // 6. Drain the third repository and pause the third host.
  const repos = page.locator("#garm-management");
  await repos.getByRole("button", { name: "Load linked repositories" }).click();
  await repos.locator(".lifecycle-controls select").selectOption(fixture.repo_c);
  await repos.getByRole("button", { name: "Inspect repository lifecycle" }).click();
  await repos.getByRole("button", { name: "Pause new repository placements" }).click();
  const confirmRepo = repos.getByRole("form", { name: "Confirm repository lifecycle action" });
  await confirmRepo.getByLabel("Audit reason").fill("drain third repository before detach");
  await confirmRepo.getByLabel("Management write token").fill(fixture.write);
  await confirmRepo.getByRole("button", { name: "Apply reviewed action" }).click();
  await expect(repos.getByRole("button", { name: "Resume repository placements" })).toBeVisible();

  await setHostMode("host-c", "disabled", "pause third host for safe detachment");

  // 7. Detach the drained scope; historical receipts remain, active scope is removed.
  await refreshUntilReady();
  await scopes.getByRole("button", { name: "Load commissioned pools" }).click();
  await rowC.getByRole("button", { name: "Review drain & detach" }).click();
  await previewDetach.getByLabel("Management write token").fill(fixture.write);
  await previewDetach.getByRole("button", { name: "Check detachment readiness" }).click();
  const confirmDetach = scopes.getByRole("form", { name: "Confirm scope detachment" });
  await expect(confirmDetach).toBeVisible({ timeout: 20_000 });
  await expect(confirmDetach).toContainText("Removes repository");
  await expect(confirmDetach).toContainText("Removes server host-c");
  await confirmDetach.getByLabel("Audit reason").fill("remove drained third host and repository");
  await confirmDetach.getByLabel("Management write token").fill(fixture.write);
  await confirmDetach.getByRole("button", { name: "Confirm detach drained scope" }).click();
  await expect(scopes.getByLabel("Pool capacity status")).toContainText("Scope detached from controller placement");

  await scopes.getByRole("button", { name: "Load commissioned pools" }).click();
  await expect(scopes.getByRole("row").filter({ hasText: fixture.pool_c })).toHaveCount(0);
  await expect(scopes.getByRole("row").filter({ hasText: "host-a" })).toHaveCount(1);
  await expect(scopes.getByRole("row").filter({ hasText: "host-b" })).toHaveCount(1);
} finally {
  await browser.close();
}
