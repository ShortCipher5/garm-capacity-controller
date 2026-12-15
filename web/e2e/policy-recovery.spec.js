import { test } from "./fixtures.js";
import { expect } from "@playwright/test";
import { randomBytes } from "node:crypto";

test("encrypted draft, repository exception and lost reply readback", async ({
  page,
}) => {
  test.setTimeout(120000);
  page.setDefaultTimeout(25000);
  const id = (n) => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");
  const group = {
    id: id(6),
    name: "Shared builds",
    hosts: ["host-a"],
    repositories: [id(1), id(2)],
    pools: [],
    limit: { cpu_millis: 4000, ram_mib: 8192, disk_mib: 80000, runners: 2 },
  };
  let policy = {
    revision: 1,
    groups: [group],
    repositories: [1, 2].map((n) => ({
      id: id(n),
      max_runners: 2,
      weight: n,
      pools: [{ id: id(n + 2), max_runners: 2, warm_idle: 0 }],
    })),
  };
  let writes = 0;
  // Model a committed write whose reply never arrives. No external requests.
  await page.route("**/admin/api/v1/broker-policy", async (route) => {
    if (route.request().method() === "GET")
      return route.fulfill({
        json: {
          advisory_only: true,
          writes_enabled: true,
          policy,
          group_charges: {},
          eligible_hosts: ["host-a"],
        },
      });
    writes++;
    policy = {
      ...route.request().postDataJSON(),
      revision: policy.revision + 1,
    };
    return route.abort("failed");
  });
  const panel = page.locator("#broker-policy");
  const weight = panel.getByLabel("Fairness weight", { exact: true });
  const passphrase = randomBytes(16).toString("hex");
  async function open() {
    await page.goto("/");
    await page.getByLabel("Admin read token").fill("a".repeat(64));
    await page.getByRole("button", { name: "Connect read-only" }).click();
    await page
      .getByRole("navigation", { name: "Fleet navigation" })
      .getByRole("link", { name: "Scaling groups", exact: true })
      .click();
    await expect(weight.first()).toHaveValue("1");
  }
  const saved = panel
    .locator("details")
    .filter({
      has: page.getByText("Save or resume policy plan", { exact: true }),
    });
  await open();
  await panel
    .getByText("Review group defaults and exceptions", { exact: true })
    .click();
  await panel.getByLabel("Template group").selectOption(id(6));
  await panel.getByLabel("Default Weight", { exact: true }).fill("5");
  await panel.getByLabel("Inherit defaults for " + id(1)).check();
  await panel.getByRole("button", { name: "Copy defaults into draft" }).click();
  await expect(weight.first()).toHaveValue("5");
  await expect(weight.last()).toHaveValue("2");
  await saved.locator("summary").click();
  await saved.getByLabel("Plan passphrase").fill(passphrase);
  await saved.getByRole("button", { name: "Save private plan" }).click();
  await expect(saved).toContainText("Encrypted on this browser");
  const ciphertext = await page.evaluate(() =>
    localStorage.getItem("fleet.local.v1.policy"),
  );
  expect(ciphertext).not.toContain(passphrase);
  expect(ciphertext).not.toContain(id(1));
  await open();
  await saved.locator("summary").click();
  await saved.getByLabel("Plan passphrase").fill(passphrase);
  await saved.getByRole("button", { name: "Resume private plan" }).click();
  await expect(saved).toContainText(
    "Draft restored against the unchanged revision",
  );
  await expect(weight.first()).toHaveValue("5");
  await panel.getByLabel("Separate management token").fill("c".repeat(64));
  await panel.getByRole("button", { name: "Save capacity policy" }).click();
  await panel.getByRole("button", { name: "Check save outcome" }).click();
  await expect(panel).toContainText("Saved revision matches the draft");
  await expect(panel.getByLabel("Separate management token")).toHaveValue("");
  expect(writes).toBe(1);
});

test("host budget recovery requires a fresh comparison and no review credentials", async ({
  page,
}) => {
  test.setTimeout(90000);
  const panel = page.locator("#management");
  const stash = panel
    .locator("details")
    .filter({
      has: page.getByText("Save or resume host budget plan", { exact: true }),
    });
  const passphrase = randomBytes(16).toString("hex");
  let mutations = 0;
  page.on("request", (r) => {
    if (r.method() !== "GET" && r.url().includes("/admin/api/")) mutations++;
  });
  const open = async () => {
    await page.goto("/");
    await page.getByLabel("Admin read token").fill("a".repeat(64));
    await page.getByRole("button", { name: "Connect read-only" }).click();
    await panel.getByLabel("Policy control").selectOption("host_budget");
    await stash.locator("summary").click();
    await stash.getByLabel("Plan passphrase").fill(passphrase);
  };
  await open();
  const field = panel.getByLabel("Budget CPU millicores", { exact: true });
  await field.fill("2700");
  await panel.getByLabel("Audit reason").fill("example not persisted");
  await stash.getByRole("button", { name: "Save private plan" }).click();
  await expect(stash).toContainText("Encrypted on this browser");
  await open();
  await stash.getByRole("button", { name: "Resume private plan" }).click();
  await panel
    .getByRole("button", { name: "Copy recovered values into budget form" })
    .click();
  await expect(field).toHaveValue("2700");
  await expect(panel.getByLabel("Audit reason")).toHaveValue("");
  expect(mutations).toBe(0);
});
