import {expect} from "@playwright/test";
import {test} from "./fixtures.js";

test("server setup checks current receipts and opens scoped policy controls without writes", async ({page}) => {
  const writes = [];
  page.on("request", request => {
    if (request.method() === "POST") writes.push(request.method());
  });
  await page.goto("/");
  await page.getByLabel("Admin read token").fill("a".repeat(64));
  await page.getByRole("button", {name: "Connect read-only"}).click();
  const setup = page.getByRole("region", {name: "Server setup progress"});
  await setup.getByText("Inspect or prepare a pinned host").click();
  await expect(page.locator("#ssh-target-registration")).toHaveJSProperty("open", true);
  await setup.getByLabel("Review enrolled server").selectOption("host-a");
  const check = setup.getByText("Check enrollment and lifecycle");
  const original = page.waitForResponse("**/hosts/host-a/lifecycle");
  await check.click();
  const lifecycle = await (await original).json();
  await expect(setup).toContainText("active reservations");
  await expect(setup.getByRole("region", {name:"Commissioning evidence"})).toContainText(lifecycle.commissioning.stage);
  await setup.getByText("Enrollment and remaining obligations").click();
  await expect(setup).toContainText("Unused grants");
  for (const [label, action] of [
    ["Review reserves", "host_headroom"],
    ["Review host budget", "host_budget"],
    ["Review shared CPU policy", "host_fair_use"],
    ["Review server lifecycle", "host_mode"],
  ]) {
    await setup.getByText(label).click();
    await expect(page.locator("#management").getByLabel("Policy control")).toHaveValue(action);
    await expect(page.locator("#management").getByLabel("Policy target")).toHaveValue("host-a");
  }
  await page.route("**/hosts/host-a/lifecycle", async route => {
    await route.fulfill({json: {...lifecycle, policy_revision: "different"}});
  });
  await check.click();
  await expect(setup.getByRole("alert")).toContainText("Refresh the overview");
  await expect(setup).not.toContainText("active reservations");
  expect(writes).toEqual([]);
});
